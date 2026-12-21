//! Exact-generation runnable authority for the HVPatch executor migration.
//!
//! The thread execution record is always transitioned before queue state is
//! acquired. Host wake edges and executor slots remain consequences of that
//! state, never authority for it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use carrick_fatal::carrick_fatal;
use parking_lot::{Condvar, Mutex};

/// A running preemption driver's claim on fairness for host-loaded slots
/// (`HostFairnessGrant`, #4141): while the newest claim
/// is held, EL1 runs no slice clock on a slot that runs a host-loaded thread,
/// and this scheduler's driver is that fairness's one owner. Only the
/// driver's own thread takes it, once it runs
/// (`RunningDriver`); it lives in the scheduler's
/// preemption state, and stopping the driver retires it under the same lock
/// ([`PreemptionState::stop_driver`]). Dropping it clears the zone's bit only
/// while it is still the newest claim, so neither a retiring owner nor an
/// unrelated scheduler's detach clears a live owner's (#4142 review P1).
/// Crate-private and linear: nothing outside the kernel can name, build or
/// hold one.
///
/// ```compile_fail,E0603
/// fn hold(_owner: carrick_kernel::kernel::scheduler::HostFairnessOwner) {}
/// ```
#[must_use = "dropping the claim hands fairness back to EL1's slice clock"]
#[derive(Debug)]
struct HostFairnessOwner {
    kernel: Arc<Kernel>,
    token: u64,
}

impl Drop for HostFairnessOwner {
    fn drop(&mut self) {
        self.kernel.release_host_fairness(self.token);
    }
}

pub use carrick_hal::{
    BudgetError, ContentionContext, CpuAffinity, CpuLoad, CpuQueueView, DEFAULT_RUN_BUDGET,
    DispatchContext, GuestCpuId, GuestCpuPolicy, MAX_RUN_BUDGET, MIN_RUN_BUDGET, PreemptionAction,
    RunBudget, SchedProcessId, SchedThreadId, SchedulingEvent, SchedulingEventKind,
    SchedulingPolicy, SchedulingStopReason, TaskPlacement, TrapError,
};

use super::Kernel;
use super::objects::{
    BlockedReason, ExecutionGeneration, ExecutorId, TaskKey, Thread, ThreadExecutionError,
    ThreadExecutionLease, ThreadExecutionState, ThreadKey, ThreadSchedulerAction,
};

mod driver;
pub use driver::PreemptionDriver;
pub(super) use driver::RunningDriver;
pub mod preemption;
pub use preemption::{
    BindingResidency, BindingResidencySnapshot, DeadlineEntry, DeliveryOutcome, DemandTicket,
    HostMonotonicClock, ManualClock, MonotonicClock, PreemptionDriverError, PreemptionReasons,
    PreemptionRequest, PreemptionState, PreemptionWork,
};

mod host_wait;
use host_wait::{ExecutorPlacement, HandoffSlot};
pub use host_wait::{HostWaitCensus, HostWaitSlotSnapshot, HostWaitToken};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct QueueKey {
    pub(crate) thread: ThreadKey,
    pub(crate) generation: ExecutionGeneration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeDisposition {
    Queued,
    Coalesced,
    Kicked,
    Pending,
}

/// Exact target identity for a scheduler wake.
///
/// Binds the wake to a specific `TaskKey`, `ThreadKey`, and source
/// `ExecutionGeneration`. A registered continuation also names its exact ID:
/// that registration can remain live through later control quanta. Reaped
/// tasks and retired generations return `Pending` without failing the carrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExactWakeTarget {
    pub task: TaskKey,
    pub thread: ThreadKey,
    pub generation: ExecutionGeneration,
    continuation: Option<crate::kernel::continuation::ContinuationId>,
}

impl ExactWakeTarget {
    pub const fn new(task: TaskKey, thread: ThreadKey, generation: ExecutionGeneration) -> Self {
        Self {
            task,
            thread,
            generation,
            continuation: None,
        }
    }

    /// The registration authenticates the continuation even after control
    /// quanta have advanced its scheduler execution generation.
    pub const fn for_continuation(
        mut self,
        continuation: crate::kernel::continuation::ContinuationId,
    ) -> Self {
        self.continuation = Some(continuation);
        self
    }

    pub const fn task(&self) -> TaskKey {
        self.task
    }

    pub const fn thread(&self) -> ThreadKey {
        self.thread
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RunQueueError {
    #[error("run queue is closed")]
    Closed,
    #[error("new root submissions are rejected while the run queue is closing")]
    SubmissionRejected,
    /// A submission-authority counter would overflow. Distinct from a closing
    /// queue for the same reason: an exhaustion is not a shutdown.
    #[error("concurrent submission authorities are exhausted")]
    AuthoritiesExhausted,
    /// A generation observer already holds the exact successor binding.
    #[error("generation observer already holds the successor binding")]
    DuplicateObserverBinding,
    /// A second generation observer was installed over a live one.
    #[error("a generation observer is already installed")]
    ObserverAlreadyInstalled,
    #[error("run queue publication authority does not match the submitted generation")]
    AuthorityMismatch,
    #[error("generation observer has no binding record for the predecessor generation")]
    ObserverBindingMissing,
    #[error("generation observer outlived its scheduler")]
    ObserverSchedulerGone,
    #[error("thread affinity residency epochs are exhausted")]
    AffinityResidencyExhausted,
    #[error("executor identifiers are exhausted")]
    ExecutorIdExhausted,
    #[error("executor is already running another exact generation")]
    ExecutorBusy,
    #[error("executor registration is stale")]
    StaleExecutor,
    #[error("exact runnable generation is not queued")]
    QueueEmpty,
    #[error("executor was poked for owner-thread control work")]
    ControlPoked,
    #[error("executor flush requested")]
    FlushRequested,
}

#[derive(Debug, thiserror::Error)]
pub enum SchedulerRetargetError {
    #[error(transparent)]
    Exec(#[from] super::exec::ExecError),
    #[error(transparent)]
    Thread(#[from] ThreadExecutionError),
    #[error(transparent)]
    Queue(#[from] RunQueueError),
    #[error("exec retarget publication failed: {0}")]
    Publication(#[from] TrapError),
}

/// Failure of [`Scheduler::settle_blocked_continuation_then`]: either the
/// settlement itself refused, or its deferred post-enrol step did (after the
/// scheduler failed the parked thread exactly once).
#[derive(Debug)]
pub enum BlockedHandoffError<E> {
    Scheduler(SchedulerError),
    AfterEnrol(E),
}

impl<E> From<SchedulerError> for BlockedHandoffError<E> {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SchedulerError {
    #[error("exact thread generation is not live")]
    UnknownThread,
    #[error(transparent)]
    Thread(#[from] ThreadExecutionError),
    #[error(transparent)]
    Queue(#[from] RunQueueError),
}

pub trait ExecutorKick: Send + Sync + std::fmt::Debug {
    /// Atomically install an exact loaded generation at the destination.
    fn try_bind(&self, binding: ExecutorBinding) -> bool;

    /// Clear only the still-matching destination binding.
    fn unbind(&self, binding: ExecutorBinding);

    /// Atomically replace one exact loaded task with its exec successor on
    /// the same physical executor.
    fn rebind_exact_with(
        &self,
        predecessor: ExecutorBinding,
        successor: ExecutorBinding,
        publish: &mut dyn FnMut() -> bool,
    ) -> bool;

    /// Revalidate and consume the exact token at the destination. The host
    /// nudge may occur only inside the successful exact-binding branch.
    fn deliver_exact(&self, token: ExecutorKickToken) -> bool;

    /// Debug view of the kick's need_resched flag; `None` when the
    /// implementation exposes none. Observability only.
    fn debug_need_resched(&self) -> Option<bool> {
        None
    }

    /// Debug view of whether an exact hardware kick is published for the
    /// bound quantum; `None` when not exposed. Observability only.
    fn debug_hardware_kick_published(&self) -> Option<bool> {
        None
    }

    fn current_binding(&self) -> Option<ExecutorBinding>;

    /// Force the executor's vCPU out of the guest if the executor waits
    /// there for work (EL1 plan 1d: an idle executor waits in the guest's
    /// scheduler, not on a host condvar), so it re-reads its control state.
    fn wake_from_guest_idle(&self) {}

    /// The executor entered a blocking inline host wait (its guest CPU is
    /// lent for the duration): nothing may wait on its stopped vCPU.
    fn host_wait_began(&self) {}

    /// The executor's blocking inline host wait ended and it has its guest
    /// CPU back.
    fn host_wait_ended(&self) {}

    /// The executor, on its own thread and holding no scheduler lock, is
    /// about to park with no guest CPU (a spare that never had one, or gave
    /// a lent one back): it will not come back to the vCPU it drove until it
    /// borrows a CPU again, so it stops driving that vCPU's slot and nothing
    /// waits there for it.
    fn parking_spare(&self) {}
}

/// An executor worker that died after its pool published it (#2420).
///
/// A dead worker shrinks the pool, and any task it held, or whose state was
/// owed back to it, can never run again: its siblings stay parked and the
/// run waits forever. The death is therefore a terminal verdict for the
/// whole carrier, owned here by the neutral scheduler. Each backend's run
/// wait applies it: it ends the run with this error instead of waiting on
/// guest work no executor will finish.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutorDeath {
    pub executor: ExecutorId,
    /// The worker's pool slot, as `executor worker died index=N` names it.
    pub worker: usize,
    /// The worker's own failure, verbatim.
    pub error: String,
}

impl std::fmt::Display for ExecutorDeath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "executor worker died index={} executor={} error={}",
            self.worker,
            self.executor.raw(),
            self.error
        )
    }
}

/// A backend's run wait, told of the carrier's executor death once.
pub trait ExecutorDeathObserver: Send + Sync {
    fn executor_died(&self, death: &ExecutorDeath);
}

pub trait DiscardRecorder: Send + Sync {
    fn record_discard(
        &self,
        executor: ExecutorId,
        thread: ThreadKey,
        row_generation: ExecutionGeneration,
        observed_state: String,
        reason: String,
    );
}

pub trait SchedulerGenerationObserver: Send + Sync {
    fn transition(
        &self,
        thread: ThreadKey,
        predecessor: ExecutionGeneration,
        successor: ExecutionGeneration,
        kind: SchedulerGenerationTransition,
    ) -> Result<(), RunQueueError>;

    /// The scheduler classified the rejection this observer just returned as
    /// [`TransitionRejection::TargetReaped`]: the exact thread is gone from
    /// the kernel graph, so no successor will ever be published for
    /// `predecessor` and nothing will ever resolve that record again.
    ///
    /// An observer that keeps per-generation state — the HVPatch binding
    /// directory keeps the task binding AND its `SubmissionAuthority` — must
    /// retire the predecessor record here. Only the scheduler can make this
    /// call: the observer sees a rejected rollover, which is also what a live
    /// target under a racing generation looks like, and retiring THAT would
    /// drop a reachable authority. Liveness is the scheduler's fact.
    fn retire_reaped(&self, _thread: ThreadKey, _predecessor: ExecutionGeneration) {}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerGenerationTransition {
    Runnable,
    Blocked,
    Terminal,
}

/// What the generation observer did with one exact transition, as its callers
/// see it.
///
/// An OUTCOME, not an error. "The observer refused" has two completely
/// different meanings and only one of them is survivable, so returning
/// `Result` let a caller write `if let Err(_)` and treat both as the benign
/// one — the round-2 swallow. There is nothing to swallow: each meaning is a
/// distinct variant every caller must branch on exhaustively. Round 4 kept the
/// fatal one out of the type by calling `std::process::abort()` inside
/// `observe_generation_transition`; it is a variant now, because the abort
/// goes through lane B's post-mortem sink and the transaction that observed it
/// still has to finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenerationTransitionOutcome {
    /// The observer recorded the successor. It is reachable and publishable.
    Recorded,
    /// The observer rejected the transition while the kernel graph still calls
    /// the target REACHABLE. The carrier is being aborted through the
    /// post-mortem sink, and this transaction still finishes so the capture
    /// describes a settled graph; the successor is withheld exactly as it is
    /// for a reaped target, but NOTHING is retired -- a reachable generation's
    /// authority is not this side's to drop.
    LostExactTransition,
    /// The target was REAPED while this transition was in flight. The
    /// successor generation is unreachable by construction — nothing can
    /// resolve the thread again — so it strands nothing, and Linux answers a
    /// wake of an exited task with a no-op rather than a fault. The caller
    /// must still finish whatever transaction it is in; it must not publish
    /// the successor.
    TargetReaped,
}

/// The two meanings of one observer REJECTION, before the fatal one is acted
/// on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionRejection {
    /// Benign: the target left the kernel graph under the transition.
    TargetReaped,
    /// Fatal: the thread IS still live, so the observer and the Kernel
    /// disagree about a REACHABLE generation. The Kernel execution state has
    /// already advanced, so an ordinary error would strand the successor
    /// outside the combined binding/authority directory and bypass logical
    /// completion.
    LostExactTransition,
}

/// What the kernel graph says about the target of one rejected transition.
///
/// Registry PRESENCE is not the question, and answering it was the round-4
/// defect. A thread can be missing from the exact scheduler registry for
/// reasons that have nothing to do with having exited — a reap that is still
/// in flight, an exec replacement mid-swap — and calling that "reaped"
/// withheld a FINISHED `go_types` process job's result: the settlement
/// published nothing, the job's `HvpatchLoopResult` was never filled, and
/// eighteen executors parked forever on an empty queue while the guest had
/// already printed PASS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerTargetLiveness {
    /// The exact thread's own execution state is terminal: `Exited` or
    /// `Failed`. Nothing will resolve this generation again.
    Terminal,
    /// The kernel graph still calls this generation reachable: the thread's
    /// execution state is not terminal, it is in no retirement record, and its
    /// task is not a zombie.
    Reachable,
}

/// Classify one observer rejection from the single fact that separates the two
/// meanings.
///
/// Split out as a pure function so BOTH arms are unit-testable.
const fn classify_transition_rejection(liveness: SchedulerTargetLiveness) -> TransitionRejection {
    match liveness {
        SchedulerTargetLiveness::Reachable => TransitionRejection::LostExactTransition,
        SchedulerTargetLiveness::Terminal => TransitionRejection::TargetReaped,
    }
}

/// What one settlement did about the thread's NEXT generation.
///
/// A settlement used to answer only "did it error", which cannot express the
/// case the exit wedge lives in: the transaction succeeded, no successor
/// exists, and the thread's process job therefore has no publisher left.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementDisposition {
    /// The successor is recorded; the thread is reachable again.
    Settled,
    /// The target was REAPED in flight. No successor exists and none ever
    /// will, so nothing will run this thread again and nothing else will fill
    /// its process job: the caller must publish the job's terminal result
    /// here. "A settled job with an unpublished result is unrepresentable"
    /// applies to this path too.
    TargetReaped,
    /// The observer and the kernel graph disagreed about a REACHABLE
    /// generation. The carrier is being aborted through the post-mortem sink,
    /// which answers the job wait; the settlement itself still finishes.
    LostExactTransition,
}

impl SettlementDisposition {
    const fn from_outcome(outcome: GenerationTransitionOutcome) -> Self {
        match outcome {
            GenerationTransitionOutcome::Recorded => Self::Settled,
            GenerationTransitionOutcome::TargetReaped => Self::TargetReaped,
            GenerationTransitionOutcome::LostExactTransition => Self::LostExactTransition,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutorKickToken {
    executor: ExecutorId,
    executor_epoch: u64,
    thread: ThreadKey,
    generation: ExecutionGeneration,
}

impl ExecutorKickToken {
    pub const fn executor(self) -> ExecutorId {
        self.executor
    }

    pub const fn executor_epoch(self) -> u64 {
        self.executor_epoch
    }

    pub const fn thread(self) -> ThreadKey {
        self.thread
    }

    pub const fn generation(self) -> ExecutionGeneration {
        self.generation
    }

    pub const fn binding(self) -> ExecutorBinding {
        ExecutorBinding {
            executor: self.executor,
            executor_epoch: self.executor_epoch,
            thread: self.thread,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutorBinding {
    executor: ExecutorId,
    executor_epoch: u64,
    thread: ThreadKey,
    generation: ExecutionGeneration,
}

impl ExecutorBinding {
    pub const fn executor(self) -> ExecutorId {
        self.executor
    }

    pub const fn executor_epoch(self) -> u64 {
        self.executor_epoch
    }

    pub const fn thread(self) -> ThreadKey {
        self.thread
    }

    pub const fn generation(self) -> ExecutionGeneration {
        self.generation
    }

    pub(in crate::kernel) const fn token(self) -> ExecutorKickToken {
        ExecutorKickToken {
            executor: self.executor,
            executor_epoch: self.executor_epoch,
            thread: self.thread,
            generation: self.generation,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResidencyFlushRequest {
    None = 0,
    Requested = 1,
}

#[derive(Debug)]
pub struct AtomicResidencyFlushRequest(AtomicU8);

impl AtomicResidencyFlushRequest {
    pub const fn new(state: ResidencyFlushRequest) -> Self {
        Self(AtomicU8::new(state as u8))
    }

    pub fn load(&self, order: Ordering) -> ResidencyFlushRequest {
        match self.0.load(order) {
            1 => ResidencyFlushRequest::Requested,
            _ => ResidencyFlushRequest::None,
        }
    }

    pub fn store(&self, state: ResidencyFlushRequest, order: Ordering) {
        self.0.store(state as u8, order);
    }

    pub fn swap(&self, state: ResidencyFlushRequest, order: Ordering) -> ResidencyFlushRequest {
        match self.0.swap(state as u8, order) {
            1 => ResidencyFlushRequest::Requested,
            _ => ResidencyFlushRequest::None,
        }
    }
}

impl Default for AtomicResidencyFlushRequest {
    fn default() -> Self {
        Self::new(ResidencyFlushRequest::None)
    }
}

#[derive(Clone, Debug)]
pub struct ExecutorRegistration {
    id: ExecutorId,
    kick: Arc<dyn ExecutorKick>,
    placement: Arc<Mutex<ExecutorPlacement>>,
    guest_idle: Arc<Mutex<Option<IdleAnnouncement>>>,
    close_observation_epoch: Arc<AtomicU64>,
    control_observation_epoch: Arc<AtomicU64>,
    flush_requested: Arc<AtomicResidencyFlushRequest>,
}

impl ExecutorRegistration {
    pub const fn id(&self) -> ExecutorId {
        self.id
    }

    pub fn bound_cpu(&self) -> Option<GuestCpuId> {
        self.placement.lock().cpu
    }

    pub fn is_spare(&self) -> bool {
        self.bound_cpu().is_none()
    }

    pub fn in_host_wait(&self) -> bool {
        self.placement.lock().waiting
    }

    pub fn flush_requested(&self) -> bool {
        self.flush_requested.load(Ordering::Acquire) == ResidencyFlushRequest::Requested
    }

    pub fn clear_flush_request(&self) {
        self.flush_requested
            .store(ResidencyFlushRequest::None, Ordering::Release);
    }

    pub(super) fn clear_guest_idle(&self) -> Option<GuestCpuId> {
        self.guest_idle
            .lock()
            .take()
            .map(|announcement| announcement.cpu.id)
    }

    fn leave_guest_idle(&self, queue: &RunQueueInner) {
        if let Some(cpu) = self.clear_guest_idle() {
            queue.propagate_wake(cpu);
        }
    }
}

#[derive(Debug)]
struct ExecutorEntry {
    kick: Arc<dyn ExecutorKick>,
    placement: Arc<Mutex<ExecutorPlacement>>,
    close_observation_epoch: Arc<AtomicU64>,
    control_observation_epoch: Arc<AtomicU64>,
    flush_requested: Arc<AtomicResidencyFlushRequest>,
}

#[derive(Debug)]
struct ExecutorDirectoryState {
    next_id: u32,
    /// Round-robin cursor for binding the next executor to a guest CPU. Every
    /// non-spare executor IS one guest CPU's `M`; there is no unbound
    /// executor, so a carrier with fewer executors than CPUs simply leaves the
    /// surplus CPUs offline rather than stranding work on a CPU nothing runs.
    next_cpu: usize,
    entries: BTreeMap<ExecutorId, ExecutorEntry>,
}

impl Default for ExecutorDirectoryState {
    fn default() -> Self {
        Self {
            next_id: 1,
            next_cpu: 0,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Default)]
struct ExecutorDirectory {
    state: Mutex<ExecutorDirectoryState>,
}

impl ExecutorDirectory {
    fn register(
        &self,
        kick: Arc<dyn ExecutorKick>,
        requested_cpu: Option<GuestCpuId>,
        is_spare: bool,
        cpu_count: usize,
    ) -> Result<ExecutorRegistration, RunQueueError> {
        let mut state = self.state.lock();
        let bound_cpu = if is_spare {
            None
        } else {
            Some(requested_cpu.unwrap_or_else(|| {
                let index = state.next_cpu % cpu_count.max(1);
                state.next_cpu = state.next_cpu.wrapping_add(1);
                GuestCpuId::new(index as u32)
            }))
        };
        let raw = state.next_id;
        if raw == 0 {
            return Err(RunQueueError::ExecutorIdExhausted);
        }
        state.next_id = raw
            .checked_add(1)
            .ok_or(RunQueueError::ExecutorIdExhausted)?;
        let id = ExecutorId::from_scheduler(raw);
        let close_observation_epoch = Arc::new(AtomicU64::new(0));
        let control_observation_epoch = Arc::new(AtomicU64::new(0));
        let flush_requested = Arc::new(AtomicResidencyFlushRequest::default());
        let placement = Arc::new(Mutex::new(ExecutorPlacement {
            cpu: bound_cpu,
            slot: None,
            waiting: false,
        }));
        let guest_idle = Arc::new(Mutex::new(None));
        state.entries.insert(
            id,
            ExecutorEntry {
                kick: Arc::clone(&kick),
                placement: Arc::clone(&placement),
                close_observation_epoch: Arc::clone(&close_observation_epoch),
                control_observation_epoch: Arc::clone(&control_observation_epoch),
                flush_requested: Arc::clone(&flush_requested),
            },
        );
        Ok(ExecutorRegistration {
            id,
            kick,
            placement,
            guest_idle,
            close_observation_epoch,
            control_observation_epoch,
            flush_requested,
        })
    }

    fn bind(
        &self,
        registration: &ExecutorRegistration,
        binding: ExecutorBinding,
    ) -> Result<(), RunQueueError> {
        let kick = self
            .state
            .lock()
            .entries
            .get(&registration.id)
            .map(|entry| Arc::clone(&entry.kick))
            .ok_or(RunQueueError::StaleExecutor)?;
        if !kick.try_bind(binding) {
            return Err(RunQueueError::ExecutorBusy);
        }
        Ok(())
    }

    fn unregister(&self, registration: &ExecutorRegistration) -> Result<(), RunQueueError> {
        let mut state = self.state.lock();
        let entry = state
            .entries
            .get(&registration.id)
            .ok_or(RunQueueError::StaleExecutor)?;
        if let Some(binding) = entry.kick.current_binding() {
            entry.kick.unbind(binding);
        }
        state.entries.remove(&registration.id);
        Ok(())
    }

    fn clear_binding(&self, registration: &ExecutorRegistration) -> Result<(), RunQueueError> {
        let kick = self
            .state
            .lock()
            .entries
            .get(&registration.id)
            .map(|entry| Arc::clone(&entry.kick))
            .ok_or(RunQueueError::StaleExecutor)?;
        if let Some(binding) = kick.current_binding() {
            kick.unbind(binding);
        }
        Ok(())
    }

    fn unbind(&self, binding: ExecutorBinding) {
        let kick = self
            .state
            .lock()
            .entries
            .get(&binding.executor)
            .map(|entry| Arc::clone(&entry.kick));
        let Some(kick) = kick else {
            return;
        };
        kick.unbind(binding);
    }

    fn rebind_exact_with(
        &self,
        predecessor: ExecutorBinding,
        successor: ExecutorBinding,
        publish: &mut dyn FnMut() -> bool,
    ) -> bool {
        let kick = self
            .state
            .lock()
            .entries
            .get(&predecessor.executor)
            .map(|entry| Arc::clone(&entry.kick));
        kick.is_some_and(|kick| kick.rebind_exact_with(predecessor, successor, publish))
    }

    fn binding_for_thread(&self, thread: ThreadKey) -> Option<ExecutorBinding> {
        let kicks: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .map(|entry| Arc::clone(&entry.kick))
            .collect();
        kicks
            .into_iter()
            .filter_map(|kick| kick.current_binding())
            .find(|binding| binding.thread == thread)
    }

    fn has_running(&self) -> bool {
        let kicks: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .map(|entry| Arc::clone(&entry.kick))
            .collect();
        kicks
            .into_iter()
            .any(|kick| kick.current_binding().is_some())
    }

    fn deliver(&self, token: ExecutorKickToken) -> bool {
        let kick = self
            .state
            .lock()
            .entries
            .get(&token.executor)
            .map(|entry| Arc::clone(&entry.kick));
        kick.is_some_and(|kick| kick.deliver_exact(token))
    }

    /// Wake the unbound executors waiting in the guest on `cpu` (or all CPUs
    /// when `cpu` is `None`).
    fn wake_guest_idle(&self, cpu: Option<GuestCpuId>) {
        let entries: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .map(|entry| (Arc::clone(&entry.kick), Arc::clone(&entry.placement)))
            .collect();
        for (kick, placement) in entries {
            let matches = cpu.is_none() || placement.lock().cpu == cpu;
            if matches && kick.current_binding().is_none() {
                kick.wake_from_guest_idle();
            }
        }
    }

    fn wake_guest_idle_executor(&self, executor: ExecutorId) {
        if let Some(kick) = self.kick_of(executor) {
            kick.wake_from_guest_idle();
        }
    }

    fn kick_of(&self, executor: ExecutorId) -> Option<Arc<dyn ExecutorKick>> {
        self.state
            .lock()
            .entries
            .get(&executor)
            .map(|entry| Arc::clone(&entry.kick))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
enum QueueLifecycle {
    #[default]
    Open = 0,
    Closing = 1,
    Closed = 2,
}

impl QueueLifecycle {
    const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Open,
            1 => Self::Closing,
            _ => Self::Closed,
        }
    }
}

#[derive(Debug)]
pub struct QueueRow {
    pub(crate) key: QueueKey,
    pub(crate) thread: Arc<Thread>,
    pub(crate) closing_authorized: bool,
}

/// Admission order within one scheduler, shared by host and guest queues.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct QueueOrder(u64);

#[derive(Debug)]
struct QueuedRow {
    row: QueueRow,
    obligation: DrainObligation,
    order: QueueOrder,
}

impl std::ops::Deref for QueuedRow {
    type Target = QueueRow;
    fn deref(&self) -> &QueueRow {
        &self.row
    }
}

#[derive(Debug)]
struct ClaimedRow {
    row: QueueRow,
    obligation: DrainObligation,
}

impl std::ops::Deref for ClaimedRow {
    type Target = QueueRow;
    fn deref(&self) -> &QueueRow {
        &self.row
    }
}

impl QueuedRow {
    fn claim(self, queue: &RunQueueInner) -> ClaimedRow {
        let Self {
            row,
            mut obligation,
            order: _,
        } = self;
        queue.claimed.fetch_add(1, Ordering::SeqCst);
        queue.claim_boundaries.fetch_add(1, Ordering::SeqCst);
        queue.total_queued.fetch_sub(1, Ordering::SeqCst);
        obligation.phase = DrainPhase::Claimed;
        ClaimedRow { row, obligation }
    }
}

#[derive(Debug)]
enum DrainPhase {
    Authority,
    Queued,
    Claimed,
    /// A blocked-continuation settlement between its claim's release and
    /// its successor's publication or exact retirement.
    Settlement,
}

/// Non-cloneable custody of one conserved drain obligation. Queued-to-claimed
/// transfer moves this value; dropping its final owner retires the obligation.
#[derive(Debug)]
struct DrainObligation {
    work: Arc<DrainWork>,
    queue: Weak<RunQueueInner>,
    phase: DrainPhase,
}

impl DrainObligation {
    fn retain(queue: &RunQueueInner, phase: DrainPhase) -> Self {
        queue.drain_work.retain();
        Self {
            work: Arc::clone(&queue.drain_work),
            queue: Weak::clone(&queue.self_weak),
            phase,
        }
    }
}

impl Drop for DrainObligation {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.upgrade() {
            match self.phase {
                DrainPhase::Authority => queue.retire_authority(),
                DrainPhase::Queued => queue.release_queued(),
                DrainPhase::Claimed => queue.finish_claim(),
                DrainPhase::Settlement => queue.release_settlement_drain(),
            }
        } else {
            self.work.release();
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct QueuedDemand {
    pub affinity: carrick_hal::CpuAffinity,
}

/// One guest CPU's local run queue and parking bookkeeping, behind that CPU's
/// OWN mutex. The carrier-wide [`RunQueueInner::state`] lock is reserved for
/// lifecycle (close/drain) and is never taken to enqueue or claim.
#[derive(Debug, Default)]
struct GuestCpuLocalState {
    rows: VecDeque<QueuedRow>,
    /// Executors parked on this CPU's condvar. Exact: incremented and
    /// decremented under this lock, so `close` can snapshot it.
    waiters: usize,
    /// Bumped by any publisher that wants this CPU to re-run its scan.
    ///
    /// A CPU samples the ticket BEFORE it announces itself idle and re-reads
    /// it under this lock immediately before parking, so a publication that
    /// lands on ANOTHER CPU in that window (which this CPU could only have
    /// found by stealing, and which therefore cannot be re-checked under this
    /// lock) is never lost: either the publisher saw the idle flag and bumped
    /// the ticket, or it did not, in which case the flag was stored after the
    /// publisher's load and this CPU's steal scan runs after the publication.
    wake_ticket: u64,
    /// Close epoch published to this CPU during close census.
    close_epoch: u64,
}

/// A guest CPU — `P` in Go's G/M/P. The unit of guest parallelism: it owns a
/// local run queue, the current task, an idle condvar for the executor bound
/// to it, and the identity the guest observes through `sched_getcpu`,
/// `getcpu(2)`, `sched_getaffinity` and `/proc/<pid>/stat` field 39.
#[derive(Debug)]
pub struct GuestCpu {
    id: GuestCpuId,
    state: Mutex<GuestCpuLocalState>,
    idle_condvar: Condvar,
    /// `rows.len()` published for lock-free load reads on the placement path.
    depth: AtomicUsize,
    /// Executors bound to this CPU that are parked, or have announced
    /// idleness and are about to park. COUNTED, not a flag: several `M`s may
    /// share one `P`, and a bool made a CPU with one executor running and two
    /// parked read "busy" to every placement and wake decision — the round-1
    /// defect that serialized a fork burst behind the parent's CPU.
    ///
    /// Incremented `SeqCst` before the final steal scan; see `wake_ticket`.
    idle: AtomicUsize,
}

impl GuestCpu {
    fn new(id: GuestCpuId) -> Self {
        Self {
            id,
            state: Mutex::new(GuestCpuLocalState::default()),
            idle_condvar: Condvar::new(),
            depth: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
        }
    }

    pub const fn id(&self) -> GuestCpuId {
        self.id
    }

    /// Queue depth. Lock-free; a placement decision reads every CPU's depth.
    pub fn queue_len(&self) -> usize {
        self.depth.load(Ordering::Acquire)
    }

    /// Executors here that are parked or about to park. Lock-free; this is
    /// the availability half of the placement signal.
    pub fn idle_executors(&self) -> usize {
        self.idle.load(Ordering::SeqCst)
    }

    /// Signal this CPU so a parked (or about-to-park) executor re-runs its
    /// scan. Takes the CPU lock so the bump cannot slip into the window
    /// between an executor's pre-park re-check and its `wait`.
    fn nudge(&self) {
        {
            let mut local = self.state.lock();
            local.wake_ticket = local.wake_ticket.wrapping_add(1);
        }
        self.idle_condvar.notify_all();
    }
}

/// One executor's idle announcement on one guest CPU.
///
/// A guard rather than two bare stores: `take_row` leaves the idle state
/// through six different returns, and a counted announcement that is dropped
/// on any of them would credit the CPU with a phantom free executor forever —
/// placement would keep aiming rows at a CPU that will never take them. The
/// count is exact because releasing is the destructor. The owned guard moves
/// into the executor registration across guest idle and back into the next
/// scan, retaining both the CPU's idle count and the single-wake chain.
#[derive(Debug)]
struct IdleAnnouncement {
    cpu: Arc<GuestCpu>,
    held: bool,
}

impl IdleAnnouncement {
    fn resume_or_new(
        cpu: &Arc<GuestCpu>,
        executor: &ExecutorRegistration,
        queue: &RunQueueInner,
    ) -> Self {
        let mut guard = executor.guest_idle.lock();
        if let Some(previous) = guard.take() {
            if previous.cpu.id == cpu.id {
                return previous;
            }
            let old_cpu = previous.cpu.id;
            drop(previous);
            drop(guard);
            queue.propagate_wake(old_cpu);
        }
        Self {
            cpu: Arc::clone(cpu),
            held: false,
        }
    }

    /// Announce BEFORE the final scan, so a publisher either sees this
    /// executor and bumps the ticket, or stored its row first and the scan
    /// finds it. Idempotent within one loop iteration.
    fn announce(&mut self) {
        if !self.held {
            self.cpu.idle.fetch_add(1, Ordering::SeqCst);
            self.held = true;
        }
    }

    fn park_in_guest(&mut self, executor: &ExecutorRegistration) {
        if self.held {
            self.held = false;
            *executor.guest_idle.lock() = Some(Self {
                cpu: Arc::clone(&self.cpu),
                held: true,
            });
        }
    }

    fn is_held(&self) -> bool {
        self.held
    }

    fn release(&mut self) {
        if self.held {
            if self.cpu.idle.fetch_sub(1, Ordering::SeqCst) == 0 {
                // An idle count that went negative means an executor released
                // an announcement it never took: placement and wake targeting
                // would both be reading a fiction from here on.
                carrick_fatal!(
                    "kernel::run_queue",
                    "idle count went negative in IdleAnnouncement::release"
                );
            }
            self.held = false;
        }
    }
}

impl Drop for IdleAnnouncement {
    fn drop(&mut self) {
        self.release();
    }
}

/// One shard of the carrier-wide exact-key directory.
///
/// A key may be queued on only one guest CPU at a time; stealing moves the
/// row, not the membership, so membership, the unpublished gate and the row
/// deferred behind that gate all live here rather than on a CPU.
#[derive(Debug, Default)]
struct QueueKeyShard {
    /// Exact keys that own a queue slot: a claimable row on some CPU, or a
    /// row held in `deferred`.
    queued: BTreeSet<QueueKey>,
    /// Exact keys whose submission authority has been admitted but not yet
    /// published. A wake for such a key is durable and coalescing, but its
    /// row is held in `deferred` instead of becoming claimable: the task's
    /// binding is still dormant, so a claim could only fail it.
    unpublished: BTreeSet<QueueKey>,
    /// Exact keys reserved BEFORE their thread was published to the Kernel as
    /// `Runnable`, by [`Scheduler::publish_initial_task_state_gated`].
    ///
    /// Distinct from `unpublished` because it has a different lifetime. An
    /// admission gate belongs to one authority and dies with it; a
    /// pre-publication reservation belongs to the THREAD's first generation
    /// and must outlive every authority that fails over it, because the clone
    /// rollback's `drop(dormant)` releases the authority while the child is
    /// still Kernel-runnable and still wakeable. It is retired only by that
    /// generation's first publication or its terminal retirement, both of
    /// which are bounded, so it cannot strand a long-lived thread's rows the
    /// way a lifetime-wide gate did (measured on the pre-per-CPU queue: a
    /// `go build` regression of 5 aborts in 46 runs, 0 in 46 on main).
    prepublication: BTreeSet<QueueKey>,
    /// The one row a wake enqueued for a gated key, held until that key is
    /// published (or, for an admission gate, until its authority is released).
    deferred: BTreeMap<QueueKey, QueueRow>,
    /// Claimable rows of threads the guest schedules (EL1 plan 1d): on no
    /// CPU queue. A service record in an EL1 run queue names each; the
    /// executor of the vCPU EL1 runs it on claims it by exact key
    /// ([`Scheduler::take_zone`]). Counted in `total_queued`.
    zone_held: BTreeMap<QueueKey, QueuedRow>,
}

impl QueueKeyShard {
    /// Whether any gate currently denies claimability for this exact key.
    fn gated(&self, key: QueueKey) -> bool {
        self.unpublished.contains(&key) || self.prepublication.contains(&key)
    }
}

#[derive(Debug, Default)]
struct RunQueueState {
    lifecycle: QueueLifecycle,
    handoffs: BTreeMap<ExecutorId, HandoffSlot>,
    host_wait_entered: u64,
    host_wait_resumed: u64,
    /// Spare executors parked on `changed`. Per-CPU waiters live in each
    /// [`GuestCpuLocalState`]; `close` snapshots both.
    spare_waiters: usize,
    close_epoch: u64,
    close_waiters_expected: usize,
    closed_waiter_observations: usize,
}

/// One conserved census of admitted authorities and queued-or-claimed rows.
/// Publication retains row custody before releasing submission custody;
/// taking a row transfers its custody to the claim without changing this count.
#[derive(Debug, Default)]
struct DrainWork(AtomicUsize);

impl DrainWork {
    fn retain(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn release(&self) {
        RunQueueInner::release_authority(&self.0, "drain work count underflow");
    }

    fn is_empty(&self) -> bool {
        let empty = self.0.load(Ordering::SeqCst) == 0;
        #[cfg(test)]
        tests::after_first_drain_work_sample();
        empty
    }
}

/// Parked executors right now, or the reason the census could not be taken.
///
/// A non-blocking reader that cannot get a run-queue lock must say so. An
/// `Option`/`0` would let "nobody is parked" and "I could not look" share one
/// value, which is precisely the confusion an abort sink cannot afford.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaiterCensus {
    /// Every run-queue lock was uncontended; this is the exact count.
    Exact(usize),
    /// A run-queue lock was held elsewhere. The reader reported it instead of
    /// joining the queue behind a holder that may itself be stuck.
    RunQueueLocked,
}

impl WaiterCensus {
    /// The count when it is exact, `None` when a lock was contended.
    pub fn exact(self) -> Option<usize> {
        match self {
            Self::Exact(count) => Some(count),
            Self::RunQueueLocked => None,
        }
    }

    /// Whether the census lost to a contended run-queue lock.
    pub fn is_run_queue_locked(self) -> bool {
        matches!(self, Self::RunQueueLocked)
    }
}

/// The run-queue picture the kernel-debug endpoint and the post-mortem sink
/// read. Every field is either published atomically or read with `try_lock`,
/// so building one never blocks.
#[derive(Clone, Debug)]
pub struct SchedulerSummary {
    /// None means the host-wait ledger was contended, never zero host waits.
    pub host_wait: Option<HostWaitCensus>,
    pub lifecycle: String,
    pub queued_len: usize,
    pub claimed: usize,
    pub waiters: WaiterCensus,
    pub control_epoch: u64,
    pub need_resched: bool,
    pub snapshot_count: u64,
    /// None means the preemption lock was contended, never an empty residency set.
    pub residencies: Option<Vec<crate::kernel::debug::dto::DebugResidencyRow>>,
    /// Rows on host CPU run queues.
    pub host_queued: usize,
    /// Zone-held runnable rows and their expected owners; None when a shard
    /// or the adoption table was contended.
    pub zone_held: Option<Vec<crate::kernel::debug::dto::DebugZoneHeldRow>>,
}

/// What a queue insertion did with one exact row. A bare `bool` said only
/// "queued or coalesced", which cannot express the third case the pre-
/// activation window needs: durably queued but deliberately NOT claimable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnqueueOutcome {
    /// The row is queued and an executor may claim it now.
    Claimable,
    /// The row is queued and held until its submission is published.
    Deferred,
    /// An exact row for this key was already queued.
    Coalesced,
}

impl EnqueueOutcome {
    /// Whether this insertion took ownership of the wake edge. A deferred row
    /// is queued exactly as a claimable one is -- `Scheduler::wake` reports
    /// `Queued` for it and a second wake coalesces onto it.
    const fn queued(self) -> bool {
        !matches!(self, Self::Coalesced)
    }
}

/// Wakes executors waiting in the guest ([`ExecutorKick::wake_from_guest_idle`]).
struct GuestIdleWaker(Box<dyn Fn(Option<GuestCpuId>) + Send + Sync>);

impl std::fmt::Debug for GuestIdleWaker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("GuestIdleWaker")
    }
}

#[derive(Debug)]
pub(crate) struct RunQueueInner {
    /// Lifecycle ONLY. Never taken to enqueue, claim, finish a claim or
    /// release an authority while the queue is open — that carrier-wide
    /// convoy is what this design exists to remove.
    state: Mutex<RunQueueState>,
    /// Lifecycle waiters: parked spare executors and `wait_closed`.
    changed: Condvar,
    /// Lock-free mirror of `state.lifecycle`, `SeqCst` so that a decrementer
    /// that misses the close and a `close` that misses the decrement cannot
    /// both happen (Dekker): one of the two always runs `maybe_finish_close`.
    lifecycle: AtomicU8,
    /// Avoid the lifecycle mutex on ordinary, non-handoff settlements.
    handoff_slots: AtomicUsize,
    wake_admissions: AtomicU64,
    control_epoch: AtomicU64,
    claimed: AtomicUsize,
    /// Monotone count of claim BOUNDARIES crossed: one per claim taken and one
    /// per claim finished.
    ///
    /// `claimed` is a level, not an edge. Two executors handing work back and
    /// forth hold it at a constant 1 while the carrier plainly progresses, and
    /// the liveness census judges "nothing moved" by comparing two censuses
    /// for EQUALITY -- so the level alone cannot tell a carrier that is
    /// working from one that is stranded. This counter is the edge term that
    /// makes an unchanged census mean exactly "no claim boundary crossed".
    claim_boundaries: AtomicU64,
    total_queued: AtomicUsize,
    /// Claimable rows on host CPU queues. `total_queued` also includes
    /// zone-held rows, which no host executor can find by stealing.
    host_queued: AtomicUsize,
    #[cfg(test)]
    steal_scan_visits: AtomicUsize,
    active_authorities: AtomicUsize,
    drain_work: Arc<DrainWork>,
    self_weak: Weak<RunQueueInner>,
    close_epoch: AtomicU64,
    /// Carrier-wide exact-key dedup, sharded so a wake never contends with an
    /// unrelated wake. A key may be queued on only one CPU at a time; work
    /// stealing moves the row, not the membership.
    keys: Vec<Mutex<QueueKeyShard>>,
    cpus: Vec<Arc<GuestCpu>>,
    /// How many executors are bound to each CPU. A CPU with none is OFFLINE:
    /// nothing runs there, so placement must never target it or the task
    /// starves until an idle CPU steals it. Stealing still drains an offline
    /// CPU, so an executor that retires never strands its queue.
    online: Vec<AtomicUsize>,
    policy: Arc<dyn SchedulingPolicy>,
    event_sequence: Arc<AtomicU64>,
    /// Threads an executor is adopting (it took a zone record of the thread
    /// off its vCPU, or reached one at a run-queue head): the first row
    /// published for the thread in that window is handed to the adopter
    /// (recorded here, not placed in the guest), and the adopter owns it.
    /// Keyed by thread, not generation: the row may be a racing wake's (a
    /// host continuation that became ready) rather than the adoption's own,
    /// and the adopter must claim it either way ([`Self::finish_zone_adoption`]).
    zone_adopt: Mutex<BTreeMap<ThreadKey, Option<QueueKey>>>,
    /// Wake executors that wait in the guest (bound to a CPU, or all); set
    /// by the scheduler that owns the executor directory.
    guest_idle_waker: std::sync::OnceLock<GuestIdleWaker>,
    #[cfg(any(test, feature = "test-support"))]
    close_census_gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    #[cfg(any(test, feature = "test-support"))]
    post_unpark_epoch_gate: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    #[cfg(test)]
    close_observation_gate: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    root_admission_gate: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(any(test, feature = "test-support"))]
    close_started_gate: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(any(test, feature = "test-support"))]
    pre_park_gate: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
    #[cfg(test)]
    flush_publication_gate: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
    #[cfg(test)]
    host_park_gate: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl RunQueueInner {
    const CLOSING_BIT: u64 = 1 << 63;
    const QUEUED_SHARDS: usize = 64;

    fn shard_index(&self, key: QueueKey) -> usize {
        (key.thread.serial.raw() as usize) % self.keys.len()
    }

    fn shard(&self, key: QueueKey) -> &Mutex<QueueKeyShard> {
        &self.keys[self.shard_index(key)]
    }

    /// Mark one admitted-but-unpublished exact key. The gate lives in the same
    /// shard the key's queue membership does, so a wake for the key and its
    /// publication are ordered against each other by one lock even though the
    /// row itself lands on a per-CPU queue.
    fn mark_unpublished(&self, key: QueueKey) {
        self.shard(key).lock().unpublished.insert(key);
    }

    /// Drop an exact key's unpublished gate and any row held behind it. The
    /// wake edge is discarded with the row because the submission it named is
    /// gone; nothing can claim that generation again. A deferred row was never
    /// on a CPU queue, so `total_queued` never counted it and does not change.
    fn clear_unpublished(&self, key: QueueKey) {
        let mut shard = self.shard(key).lock();
        // The ADMISSION gate dies with its authority, as it did in 119f07e97.
        // What must NOT die with it is the thread's pre-publication
        // reservation: the clone rollback's `drop(dormant)` releases this
        // authority while the child is still Kernel-runnable and wakeable, and
        // a claim there is the abort the reservation exists to stop.
        shard.unpublished.remove(&key);
        if shard.deferred.remove(&key).is_some() {
            shard.queued.remove(&key);
        }
    }

    /// Reserve one exact key ahead of its thread's Kernel publication, so the
    /// key is unclaimable from the instant a producer can wake it.
    fn reserve_prepublication(&self, key: QueueKey) {
        self.shard(key).lock().prepublication.insert(key);
    }

    /// Retire every gate on one exact key, and the row held behind it. Only
    /// the terminal retirement of that exact generation may do this: after
    /// `fail_runnable_exact` / `fail_blocked_exact` the Kernel refuses to
    /// queue the generation at all, so a gate has nothing left to guard and
    /// keeping it would leak one entry per failed submission.
    fn retire_gates(shard: &mut QueueKeyShard, key: QueueKey) {
        shard.unpublished.remove(&key);
        shard.prepublication.remove(&key);
    }

    /// Move an unpublished gate (and the row deferred behind it) from one
    /// exact key to another. The two keys may hash to different shards, so
    /// both are taken in index order.
    fn retarget_unpublished_gate(&self, from: QueueKey, to: QueueKey) {
        if from == to {
            return;
        }
        let (source_index, target_index) = (self.shard_index(from), self.shard_index(to));
        if source_index == target_index {
            let mut shard = self.keys[source_index].lock();
            if shard.unpublished.remove(&from) {
                shard.unpublished.insert(to);
            }
            if let Some(mut held) = shard.deferred.remove(&from) {
                shard.queued.remove(&from);
                held.key = to;
                shard.queued.insert(to);
                shard.deferred.insert(to, held);
            }
            return;
        }
        let (low, high) = if source_index < target_index {
            (source_index, target_index)
        } else {
            (target_index, source_index)
        };
        let mut low_shard = self.keys[low].lock();
        let mut high_shard = self.keys[high].lock();
        let (source, target) = if source_index < target_index {
            (&mut *low_shard, &mut *high_shard)
        } else {
            (&mut *high_shard, &mut *low_shard)
        };
        if source.unpublished.remove(&from) {
            target.unpublished.insert(to);
        }
        if let Some(mut held) = source.deferred.remove(&from) {
            source.queued.remove(&from);
            held.key = to;
            target.queued.insert(to);
            target.deferred.insert(to, held);
        }
    }

    fn lifecycle(&self) -> QueueLifecycle {
        QueueLifecycle::from_raw(self.lifecycle.load(Ordering::SeqCst))
    }

    fn publish_lifecycle(&self, state: &mut RunQueueState, next: QueueLifecycle) {
        state.lifecycle = next;
        self.lifecycle.store(next as u8, Ordering::SeqCst);
    }

    fn poke_control(&self) {
        if self.control_epoch.fetch_add(1, Ordering::AcqRel) == u64::MAX {
            carrick_fatal!(
                "kernel::scheduler_control",
                "control epoch overflow in poke_control"
            );
        }
        self.nudge_all_cpus();
        self.changed.notify_all();
    }

    fn nudge_all_cpus(&self) {
        for cpu in &self.cpus {
            cpu.nudge();
        }
        self.wake_guest_idle(None);
    }

    fn wake_guest_idle(&self, cpu: Option<GuestCpuId>) {
        if let Some(waker) = self.guest_idle_waker.get() {
            (waker.0)(cpu);
        }
    }

    fn try_admit_wake(self: &Arc<Self>) -> Result<WakeAdmission, RunQueueError> {
        let mut observed = self.wake_admissions.load(Ordering::Acquire);
        loop {
            if observed & Self::CLOSING_BIT != 0 {
                return Err(RunQueueError::Closed);
            }
            let count = observed & !Self::CLOSING_BIT;
            let next = count
                .checked_add(1)
                .filter(|next| *next < Self::CLOSING_BIT)
                .ok_or(RunQueueError::AuthoritiesExhausted)?;
            match self.wake_admissions.compare_exchange_weak(
                observed,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(WakeAdmission {
                        queue: Arc::downgrade(self),
                        active: true,
                    });
                }
                Err(actual) => observed = actual,
            }
        }
    }

    fn begin_close(&self) {
        self.wake_admissions
            .fetch_or(Self::CLOSING_BIT, Ordering::AcqRel);
    }

    fn active_wake_admissions(&self) -> u64 {
        self.wake_admissions.load(Ordering::Acquire) & !Self::CLOSING_BIT
    }

    fn release_wake_admission(&self) {
        let previous = self.wake_admissions.fetch_sub(1, Ordering::SeqCst);
        if previous & !Self::CLOSING_BIT == 0 {
            carrick_fatal!(
                "kernel::run_queue_admissions",
                "wake admission count underflow in release_wake_admission"
            );
        }
        self.settle_close_if_closing();
    }

    /// The one place a drain-relevant decrement pays for the carrier lock —
    /// and only once the queue is closing. While open this is a single
    /// `SeqCst` load, which is the whole point of the per-CPU design.
    fn settle_close_if_closing(&self) {
        if self.lifecycle() == QueueLifecycle::Open {
            return;
        }
        {
            let mut state = self.state.lock();
            self.maybe_finish_close(&mut state);
            self.changed.notify_all();
        }
        self.nudge_all_cpus();
    }

    /// Per-CPU executor availability and backlog, for the placement policy.
    /// Lock-free: a placement is taken on every wake.
    fn cpu_loads(&self, loads: &mut [CpuLoad; carrick_hal::MAX_GUEST_CPUS]) -> usize {
        for (index, (slot, cpu)) in loads.iter_mut().zip(self.cpus.iter()).enumerate() {
            *slot = CpuLoad {
                queued: cpu.queue_len(),
                idle: cpu.idle_executors(),
                bound: self
                    .online
                    .get(index)
                    .map(|slot| slot.load(Ordering::Acquire))
                    .unwrap_or(0),
            };
        }
        self.cpus.len()
    }

    fn cpu_load(&self, cpu: GuestCpuId) -> CpuLoad {
        let index = cpu.as_usize();
        let (queued, idle) = self
            .cpus
            .get(index)
            .map_or((0, 0), |c| (c.queue_len(), c.idle_executors()));
        let bound = self
            .online
            .get(index)
            .map_or(0, |slot| slot.load(Ordering::Acquire));
        CpuLoad {
            queued,
            idle,
            bound,
        }
    }

    fn set_executor_online(&self, cpu: GuestCpuId, online: bool) {
        let Some(slot) = self.online.get(cpu.as_usize()) else {
            return;
        };
        if online {
            slot.fetch_add(1, Ordering::AcqRel);
        } else if slot.fetch_sub(1, Ordering::AcqRel) == 0 {
            carrick_fatal!(
                "kernel::run_queue",
                "executor online count underflow in set_executor_online"
            );
        }
    }

    /// The CPUs that currently have an executor. Empty only before the pool
    /// starts, where any CPU is as good as another.
    fn online_mask(&self) -> Option<CpuAffinity> {
        let mut words = [0u64; carrick_hal::MAX_GUEST_CPUS.div_ceil(64)];
        let mut any = false;
        for (index, slot) in self.online.iter().enumerate() {
            if slot.load(Ordering::Acquire) > 0 {
                words[index / 64] |= 1u64 << (index % 64);
                any = true;
            }
        }
        any.then(|| CpuAffinity::from_words(&words))
    }

    fn select_cpu(&self, thread: &Thread) -> GuestCpuId {
        let mut loads = [CpuLoad::default(); carrick_hal::MAX_GUEST_CPUS];
        let ncpu = self.cpu_loads(&mut loads);
        let declared = thread.affinity();
        // The guest's mask says where the task MAY run; the online set says
        // where anything runs at all. A policy is only ever offered CPUs that
        // satisfy both, so it cannot place a task onto a CPU with no `M`.
        let affinity = match self.online_mask() {
            Some(online) if !declared.intersect(&online).is_empty() => declared.intersect(&online),
            _ => declared,
        };
        let placement = TaskPlacement {
            thread: SchedThreadId::new(thread.key().serial.raw()),
            process: SchedProcessId::new(thread.task_key().serial.raw()),
            last_cpu: thread.last_cpu(),
            affinity,
            cpus: &loads[..ncpu],
        };
        let chosen = self.policy.select_cpu(&placement);
        // The mechanism, not the policy, owns the affinity guarantee: a policy
        // that answers out of range or outside the mask does not get to place
        // a task where the guest was promised it cannot run.
        if chosen.as_usize() < ncpu && affinity.is_allowed(chosen) {
            return chosen;
        }
        affinity
            .first_allowed(ncpu)
            .unwrap_or_else(|| GuestCpuId::new(0))
    }

    fn drain_ready(&self) -> bool {
        // Close excludes new wake admissions. An existing wake must publish
        // its work before releasing admission, so sample that gate first.
        self.active_wake_admissions() == 0 && self.drain_work.is_empty()
    }

    fn retain_queued_row(&self, row: QueueRow) -> QueuedRow {
        let obligation = DrainObligation::retain(self, DrainPhase::Queued);
        self.total_queued.fetch_add(1, Ordering::SeqCst);
        // Reuse the scheduler's event ordering, not a second clock. Moving
        // this retained row to host fallback preserves its original place.
        let order = QueueOrder(self.event_sequence.fetch_add(1, Ordering::Relaxed));
        QueuedRow {
            row,
            obligation,
            order,
        }
    }

    fn release_queued(&self) {
        self.total_queued.fetch_sub(1, Ordering::SeqCst);
        self.drain_work.release();
        self.settle_close_if_closing();
    }

    fn maybe_finish_close(&self, state: &mut RunQueueState) {
        if state.lifecycle != QueueLifecycle::Closing || !self.drain_ready() {
            return;
        }
        if state.closed_waiter_observations >= state.close_waiters_expected {
            self.publish_lifecycle(state, QueueLifecycle::Closed);
        }
        self.changed.notify_all();
    }

    fn enqueue(
        &self,
        row: QueueRow,
        closing_authorized: bool,
        target_cpu: Option<GuestCpuId>,
    ) -> Result<EnqueueOutcome, RunQueueError> {
        match self.lifecycle() {
            QueueLifecycle::Closed => return Err(RunQueueError::Closed),
            QueueLifecycle::Closing if !closing_authorized => {
                return Err(RunQueueError::SubmissionRejected);
            }
            _ => {}
        }
        if crate::el1_zone::schedules_in_guest() {
            return Ok(self.enqueue_zone(row));
        }
        let affinity = row.thread.affinity();
        let target = target_cpu
            .filter(|cpu| cpu.as_usize() < self.cpus.len() && affinity.is_allowed(*cpu))
            .unwrap_or_else(|| self.select_cpu(&row.thread));
        let index = target.as_usize().min(self.cpus.len().saturating_sub(1));
        let cpu = &self.cpus[index];
        let key = row.key;
        let task = SchedThreadId::new(row.thread.key().serial.raw());
        let process = SchedProcessId::new(row.thread.task_key().serial.raw());

        let waiter_present = {
            let mut local = cpu.state.lock();
            let mut shard = self.shard(key).lock();
            if shard.queued.contains(&key) {
                return Ok(EnqueueOutcome::Coalesced);
            }
            shard.queued.insert(key);
            if shard.gated(key) {
                // The submission that owns this exact generation is admitted
                // but still dormant, or the thread was reserved ahead of its
                // Kernel publication and owns no submission at all. Either way
                // no binding is resolvable for the key yet.
                //
                // Own the wake edge -- it must not be lost
                // -- and hold the row off every CPU queue until publication
                // makes the binding resolvable. A deferred row is invisible to
                // a claim, a steal and a nudge alike, which is the whole point:
                // on the per-CPU representation "not claimable" also has to
                // mean "not stealable".
                shard.deferred.insert(key, row);
                return Ok(EnqueueOutcome::Deferred);
            }
            drop(shard);
            local.rows.push_back(self.retain_queued_row(row));
            cpu.depth.store(local.rows.len(), Ordering::Release);
            self.host_queued.fetch_add(1, Ordering::SeqCst);
            local.wake_ticket = local.wake_ticket.wrapping_add(1);
            local.waiters > 0 || cpu.idle_executors() > 0
        };
        cpu.idle_condvar.notify_one();
        self.wake_guest_idle(Some(cpu.id));
        if !waiter_present {
            // Nobody is parked on the target CPU, so its executor is busy with
            // a task and this row would wait behind it. Go's `wakep`: hand it
            // to an idle CPU that can steal it.
            self.wake_idle_cpu(cpu.id);
        }
        let sequence = self.event_sequence.fetch_add(1, Ordering::Relaxed);
        self.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task,
            process,
            cpu: Some(cpu.id),
            kind: SchedulingEventKind::Runnable,
        });
        Ok(EnqueueOutcome::Claimable)
    }

    /// Publish the exact row an activated submission owns, releasing any row
    /// a wake queued for it while it was dormant.
    ///
    /// This is the ONLY transition that clears a key's unpublished mark, and
    /// it is the same critical section that moves the row onto a CPU queue, so
    /// a row can never be claimed (or stolen) before its submission is active.
    fn publish(&self, row: QueueRow) -> Result<EnqueueOutcome, RunQueueError> {
        if self.lifecycle() == QueueLifecycle::Closed {
            return Err(RunQueueError::Closed);
        }
        if crate::el1_zone::schedules_in_guest() {
            return Ok(self.publish_zone(row));
        }
        let key = row.key;
        let affinity = row.thread.affinity();
        let target = self.select_cpu(&row.thread);
        let index = target.as_usize().min(self.cpus.len().saturating_sub(1));
        let index = if affinity.is_allowed(GuestCpuId::new(index as u32)) {
            index
        } else {
            0
        };
        let cpu = &self.cpus[index];
        let task = SchedThreadId::new(row.thread.key().serial.raw());
        let process = SchedProcessId::new(row.thread.task_key().serial.raw());

        let waiter_present = {
            let mut local = cpu.state.lock();
            let mut shard = self.shard(key).lock();
            // Publication is the ordinary lift for BOTH gates: the admission
            // gate of the submission being published, and the thread's
            // pre-publication reservation, whose first generation this is.
            Self::retire_gates(&mut shard, key);
            let publishable = if let Some(held) = shard.deferred.remove(&key) {
                // The membership a deferred wake took stays; only the row moves.
                held
            } else if shard.queued.contains(&key) {
                return Ok(EnqueueOutcome::Coalesced);
            } else {
                shard.queued.insert(key);
                row
            };
            drop(shard);
            local.rows.push_back(self.retain_queued_row(publishable));
            cpu.depth.store(local.rows.len(), Ordering::Release);
            self.host_queued.fetch_add(1, Ordering::SeqCst);
            local.wake_ticket = local.wake_ticket.wrapping_add(1);
            local.waiters > 0 || cpu.idle_executors() > 0
        };
        cpu.idle_condvar.notify_one();
        self.wake_guest_idle(Some(cpu.id));
        if !waiter_present {
            self.wake_idle_cpu(cpu.id);
        }
        let sequence = self.event_sequence.fetch_add(1, Ordering::Relaxed);
        self.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task,
            process,
            cpu: Some(cpu.id),
            kind: SchedulingEventKind::Runnable,
        });
        Ok(EnqueueOutcome::Claimable)
    }

    /// [`Self::enqueue`] for a thread the guest schedules (EL1 plan 1d): the
    /// claimable row is held off every CPU queue and a service record in an
    /// EL1 run queue names it.
    fn enqueue_zone(&self, row: QueueRow) -> EnqueueOutcome {
        let key = row.key;
        let thread = Arc::clone(&row.thread);
        {
            let mut shard = self.shard(key).lock();
            if shard.queued.contains(&key) {
                return EnqueueOutcome::Coalesced;
            }
            shard.queued.insert(key);
            if shard.gated(key) {
                shard.deferred.insert(key, row);
                return EnqueueOutcome::Deferred;
            }
            shard.zone_held.insert(key, self.retain_queued_row(row));
        }
        self.place_zone_row(&thread, key);
        self.note_zone_runnable(&thread);
        EnqueueOutcome::Claimable
    }

    fn note_zone_runnable(&self, thread: &Thread) {
        let sequence = self.event_sequence.fetch_add(1, Ordering::Relaxed);
        self.policy.on_event(&SchedulingEvent {
            sequence,
            thread: SchedThreadId::new(thread.key().serial.raw()),
            process: SchedProcessId::new(thread.task_key().serial.raw()),
            cpu: None,
            kind: SchedulingEventKind::Runnable,
        });
    }

    /// [`Self::publish`] for a thread the guest schedules.
    fn publish_zone(&self, row: QueueRow) -> EnqueueOutcome {
        let key = row.key;
        let thread = Arc::clone(&row.thread);
        {
            let mut shard = self.shard(key).lock();
            Self::retire_gates(&mut shard, key);
            let publishable = if let Some(held) = shard.deferred.remove(&key) {
                held
            } else if shard.queued.contains(&key) {
                return EnqueueOutcome::Coalesced;
            } else {
                shard.queued.insert(key);
                row
            };
            shard
                .zone_held
                .insert(key, self.retain_queued_row(publishable));
        }
        self.place_zone_row(&thread, key);
        self.note_zone_runnable(&thread);
        EnqueueOutcome::Claimable
    }

    /// Queue the held row's thread in the guest, unless the executor that
    /// woke it adopts it itself. With no record to spare it goes to a CPU
    /// queue, whose executor takes it on the host (and is woken for it).
    fn place_zone_row(&self, thread: &Thread, key: QueueKey) {
        {
            let mut adopting = self.zone_adopt.lock();
            if let Some(handed) = adopting.get_mut(&key.thread)
                && handed.is_none()
            {
                // Handed to the adopter, which claims it at
                // `finish_zone_adoption`: it has an owner.
                *handed = Some(key);
                return;
            }
        }
        if crate::el1_zone::place_service(thread, key.generation) {
            return;
        }
        self.release_zone_row(key);
    }

    /// Every zone-held row, with the owner expected to run it, for a wedge
    /// census. Never blocks: a contended shard or adoption table yields None.
    fn zone_held_census(&self) -> Option<Vec<crate::kernel::debug::dto::DebugZoneHeldRow>> {
        let adopting = self.zone_adopt.try_lock()?;
        let mut rows = Vec::new();
        for shard in &self.keys {
            let shard = shard.try_lock()?;
            for (key, row) in &shard.zone_held {
                let handed = adopting.get(&key.thread) == Some(&Some(*key));
                rows.push(crate::kernel::debug::dto::DebugZoneHeldRow {
                    thread: crate::kernel::debug::dto::thread_key(key.thread),
                    generation: key.generation.raw(),
                    owner: if handed { "adopter" } else { "el1-service" }.to_owned(),
                    state: row
                        .thread
                        .execution_diagnostic_until(std::time::Instant::now()),
                });
            }
        }
        Some(rows)
    }

    /// An executor starts adopting `thread`: rows published for it until
    /// [`Self::finish_zone_adoption`] are handed to that executor. A second
    /// concurrent adopter joins the same window (never erasing a handed row).
    fn begin_zone_adoption(&self, thread: ThreadKey) {
        self.zone_adopt.lock().entry(thread).or_insert(None);
    }

    /// End the adoption window of `thread`: the row handed to the adopter,
    /// which it must claim ([`RunQueue::take_zone`]). `None`: no row was
    /// published for the thread in the window (a racing wake coalesced it
    /// into a row that some other owner holds).
    fn finish_zone_adoption(&self, thread: ThreadKey) -> Option<QueueKey> {
        self.zone_adopt.lock().remove(&thread).flatten()
    }

    /// Move the held row of `key` to a host run queue: no vCPU slot can take
    /// a service thread for it (EL1 plan 1d; the fallback when every slot
    /// that could is stopped).
    fn release_zone_row(&self, key: QueueKey) {
        let Some(row) = self.shard(key).lock().zone_held.remove(&key) else {
            return;
        };
        let target = self.select_cpu(&row.thread);
        let cpu = &self.cpus[target.as_usize().min(self.cpus.len().saturating_sub(1))];
        let waiter_present = {
            let mut local = cpu.state.lock();
            local.rows.push_back(row);
            cpu.depth.store(local.rows.len(), Ordering::Release);
            self.host_queued.fetch_add(1, Ordering::SeqCst);
            local.wake_ticket = local.wake_ticket.wrapping_add(1);
            local.waiters > 0 || cpu.idle_executors() > 0
        };
        cpu.idle_condvar.notify_one();
        self.wake_guest_idle(Some(cpu.id));
        if !waiter_present {
            self.wake_idle_cpu(cpu.id);
        }
    }

    /// Take the held row of exact `key` for a claim (EL1 plan 1d).
    fn take_zone_row(&self, key: QueueKey) -> Option<ClaimedRow> {
        let row = {
            let mut shard = self.shard(key).lock();
            let row = shard.zone_held.remove(&key)?;
            shard.queued.remove(&key);
            row
        };
        Some(row.claim(self))
    }

    /// Nudge one idle CPU other than `origin` so it re-runs its steal scan —
    /// Go's `wakep`. Exactly one, never a herd: the woken executor continues
    /// the chain itself (`propagate_wake`) if work is still queued when it
    /// takes a row, so the wake spreads until either the queues are empty or
    /// no CPU is idle.
    ///
    /// The scan starts after `origin` and wraps, so a burst does not pile
    /// every nudge onto the lowest-numbered idle CPU.
    fn wake_idle_cpu(&self, origin: GuestCpuId) {
        let ncpu = self.cpus.len();
        if ncpu == 0 {
            return;
        }
        let start = (origin.as_usize() + 1) % ncpu;
        for step in 0..ncpu {
            let index = (start + step) % ncpu;
            let cpu = &self.cpus[index];
            if cpu.id != origin && cpu.idle_executors() > 0 {
                cpu.nudge();
                self.wake_guest_idle(Some(cpu.id));
                return;
            }
        }
    }

    /// The next link in the wake chain: an executor that was woken to scan and
    /// FOUND work hands the remaining backlog to the next idle CPU before it
    /// starts running.
    ///
    /// Without this, `enqueue`'s single nudge is lossy — the woken executor
    /// may take a different row than the one that nudged it, and that row then
    /// waits until its own CPU's running task blocks. With it, "a runnable row
    /// exists while an executor is parked" is only ever transient.
    fn propagate_wake(&self, stealer: GuestCpuId) {
        if self.total_queued.load(Ordering::SeqCst) > 0 {
            self.wake_idle_cpu(stealer);
        }
    }

    /// Pop `cpu`'s FIFO head (or the policy's choice), accounting the claim.
    /// A guest service already waiting on this CPU bounds eligible host rows.
    fn pop_local(&self, cpu: &GuestCpu, before: Option<QueueOrder>) -> Option<ClaimedRow> {
        if !self.policy.inspects_queues() {
            let mut local = cpu.state.lock();
            if before.is_some_and(|limit| local.rows.front().is_none_or(|row| row.order >= limit)) {
                return None;
            }
            let row = local.rows.pop_front()?;
            return Some(self.finish_removal(&mut local, cpu, row));
        }

        // Custom pick: snapshot under lock, invoke policy callback outside lock,
        // then reacquire lock and revalidate the chosen row.
        let (queued, snapshot_entries): (Vec<SchedThreadId>, Vec<(SchedThreadId, QueueKey)>) = {
            let local = cpu.state.lock();
            if local.rows.is_empty() {
                return None;
            }
            local
                .rows
                .iter()
                .filter(|row| before.is_none_or(|limit| row.order < limit))
                .map(|row| {
                    let id = SchedThreadId::new(row.thread.key().serial.raw());
                    (id, (id, row.key))
                })
                .unzip()
        };
        if queued.is_empty() {
            return None;
        }

        let chosen = self.policy.pick_next(&CpuQueueView {
            cpu: cpu.id,
            queued: &queued,
        });

        let mut local = cpu.state.lock();
        if local.rows.is_empty() {
            return None;
        }

        let position = if let Some(chosen_id) = chosen {
            let expected_key = snapshot_entries
                .iter()
                .find(|(id, _)| *id == chosen_id)
                .map(|(_, key)| *key);
            if let Some(expected_key) = expected_key {
                local.rows.iter().position(|row| {
                    row.key == expected_key && before.is_none_or(|limit| row.order < limit)
                })
            } else {
                None
            }
        } else {
            None
        };

        // A policy callback can race publication/removal. Revalidate the
        // cutoff as well as the key; a younger row cannot bypass the service.
        let pos = position.or_else(|| {
            local
                .rows
                .iter()
                .position(|row| before.is_none_or(|limit| row.order < limit))
        })?;
        let row = local.rows.remove(pos)?;
        Some(self.finish_removal(&mut local, cpu, row))
    }

    /// Taking a row transfers its drain obligation to the claim. The separate
    /// diagnostic counts may overlap, but never decide whether close drained.
    fn finish_removal(
        &self,
        local: &mut GuestCpuLocalState,
        cpu: &GuestCpu,
        row: QueuedRow,
    ) -> ClaimedRow {
        crate::el1_zone::count_host_queue_claim();
        self.shard(row.key).lock().queued.remove(&row.key);
        cpu.depth.store(local.rows.len(), Ordering::Release);
        self.host_queued.fetch_sub(1, Ordering::SeqCst);
        row.claim(self)
    }

    /// `findrunnable`'s steal: an idle CPU takes work from the longest queue,
    /// honouring the stolen task's affinity mask.
    fn try_steal(&self, stealer: GuestCpuId) -> Option<ClaimedRow> {
        // Zone-held rows count towards lifecycle drain but cannot appear on a
        // host CPU queue. This also avoids allocating/sorting a victim list
        // twice on every empty executor handoff.
        if self.host_queued.load(Ordering::SeqCst) == 0 {
            return None;
        }
        if self.policy.inspects_queues()
            && let Some(row) = self.policy_steal(stealer)
        {
            return Some(row);
        }
        let mut victims: Vec<(usize, usize)> = self
            .cpus
            .iter()
            .enumerate()
            .filter(|(index, cpu)| {
                #[cfg(test)]
                self.steal_scan_visits.fetch_add(1, Ordering::Relaxed);
                *index != stealer.as_usize() && cpu.queue_len() > 0
            })
            .map(|(index, cpu)| (index, cpu.queue_len()))
            .collect();
        victims.sort_by_key(|(_, depth)| std::cmp::Reverse(*depth));
        for (index, _) in victims {
            let victim = &self.cpus[index];
            let mut local = victim.state.lock();
            // Steal from the TAIL: the head is the oldest row and the most
            // likely to still be warm on its owner.
            let Some(position) = local
                .rows
                .iter()
                .rposition(|row| row.thread.affinity().is_allowed(stealer))
            else {
                continue;
            };
            let row = local.rows.remove(position)?;
            return Some(self.finish_removal(&mut local, victim, row));
        }
        None
    }

    fn policy_steal(&self, stealer: GuestCpuId) -> Option<ClaimedRow> {
        struct CpuStealSnapshot {
            cpu: GuestCpuId,
            queued: Vec<SchedThreadId>,
            entries: Vec<(SchedThreadId, QueueKey)>,
        }

        let snapshots: Vec<CpuStealSnapshot> = self
            .cpus
            .iter()
            .filter(|cpu| cpu.id != stealer)
            .map(|cpu| {
                let local = cpu.state.lock();
                let (queued, entries) = local
                    .rows
                    .iter()
                    .map(|row| {
                        let id = SchedThreadId::new(row.thread.key().serial.raw());
                        (id, (id, row.key))
                    })
                    .unzip();
                CpuStealSnapshot {
                    cpu: cpu.id,
                    queued,
                    entries,
                }
            })
            .collect();

        let views: Vec<CpuQueueView<'_>> = snapshots
            .iter()
            .map(|s| CpuQueueView {
                cpu: s.cpu,
                queued: s.queued.as_slice(),
            })
            .collect();

        let (victim_id, task) = self.policy.steal(stealer, &views)?;
        if victim_id == stealer {
            return None;
        }

        let snapshot = snapshots.iter().find(|s| s.cpu == victim_id)?;
        let expected_key = snapshot
            .entries
            .iter()
            .find(|(id, _)| *id == task)
            .map(|(_, key)| *key)?;

        let victim = self.cpus.get(victim_id.as_usize())?;
        let mut local = victim.state.lock();
        let position = local
            .rows
            .iter()
            .position(|row| row.key == expected_key && row.thread.affinity().is_allowed(stealer))?;
        let row = local.rows.remove(position)?;
        Some(self.finish_removal(&mut local, victim, row))
    }

    fn release_authority(count: &AtomicUsize, underflow: &'static str) {
        if count
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                count.checked_sub(1)
            })
            .is_err()
        {
            carrick_fatal!("kernel::run_queue", "{underflow}");
        }
    }

    fn finish_claim(&self) {
        Self::release_authority(&self.claimed, "claimed count underflow in finish_claim");
        self.claim_boundaries.fetch_add(1, Ordering::SeqCst);
        self.drain_work.release();
        self.settle_close_if_closing();
    }

    /// Retire the obligation a blocked-continuation settlement kept across
    /// its seat handoff. Its successor is published (or exactly retired) by
    /// now, so a closing queue may finish.
    fn release_settlement_drain(&self) {
        self.drain_work.release();
        self.settle_close_if_closing();
    }

    fn retire_authority(&self) {
        Self::release_authority(
            &self.active_authorities,
            "active authorities count underflow in release_authority",
        );
        self.drain_work.release();
        #[cfg(test)]
        tests::after_authority_release();
        self.settle_close_if_closing();
    }

    /// Admit one authority. The lifecycle check and the increment are one
    /// transaction under the carrier lock, so a `close` can never observe a
    /// drained queue while an admission is in flight.
    fn admit_authority_locked(
        &self,
        state: &RunQueueState,
    ) -> Result<DrainObligation, RunQueueError> {
        if state.lifecycle == QueueLifecycle::Closed {
            return Err(RunQueueError::Closed);
        }
        if self
            .active_authorities
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                count.checked_add(1)
            })
            .is_err()
        {
            return Err(RunQueueError::SubmissionRejected);
        }
        Ok(DrainObligation::retain(self, DrainPhase::Authority))
    }

    fn admit_authority(&self) -> Result<DrainObligation, RunQueueError> {
        let state = self.state.lock();
        self.admit_authority_locked(&state)
    }

    /// Admit one authority whose exact key is not published yet. Marking the
    /// gate is part of the admission, so an admitted authority never exists
    /// without it.
    fn admit_unpublished_authority(&self, key: QueueKey) -> Result<DrainObligation, RunQueueError> {
        let obligation = self.admit_authority()?;
        self.mark_unpublished(key);
        Ok(obligation)
    }

    pub(crate) fn snapshot_queued_demands(&self) -> Vec<QueuedDemand> {
        let mut demands = Vec::new();
        for cpu in &self.cpus {
            let local = cpu.state.lock();
            for row in &local.rows {
                demands.push(QueuedDemand {
                    affinity: row.thread.affinity(),
                });
            }
        }
        demands
    }
}

/// What one pass of `take_row_bound` found.
enum BoundTake {
    Row(ClaimedRow),
    /// A host-wait slot was released: scan again.
    Released,
    /// Nothing to take; a blocking caller would park here.
    WouldPark,
}

#[derive(Debug)]
struct WakeAdmission {
    queue: Weak<RunQueueInner>,
    active: bool,
}

impl Drop for WakeAdmission {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(queue) = self.queue.upgrade() {
            queue.release_wake_admission();
        }
        self.active = false;
    }
}

/// Process-owned first-generation capacity, without a running-thread grant.
pub struct ProcessBirthSubmission {
    owner: TaskKey,
    authority: SubmissionAuthority,
}

impl std::fmt::Debug for ProcessBirthSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessBirthSubmission")
            .field("owner", &self.owner)
            .field("thread", &self.authority.thread_key())
            .finish_non_exhaustive()
    }
}

impl ProcessBirthSubmission {
    pub fn activate(
        self,
        scheduler: &Scheduler,
        thread: &Arc<Thread>,
    ) -> Result<SubmissionAuthority, Self> {
        if thread.task_key() != self.owner
            || thread.key() != self.authority.thread_key()
            || thread.execution_state().generation() != Some(self.authority.generation())
            || !Weak::ptr_eq(&self.authority.kernel, &Arc::downgrade(&scheduler.kernel))
            || !Weak::ptr_eq(
                &self.authority.queue,
                &Arc::downgrade(&scheduler.queue.inner),
            )
            || scheduler
                .kernel
                .exact_thread_for_scheduler(thread.key())
                .is_none_or(|live| !Arc::ptr_eq(&live, thread))
        {
            return Err(self);
        }
        Ok(self.authority)
    }
}

/// Queue authority retained by an exact active generation. New roots may be
/// admitted only while open; descendants of this retained authority may be
/// admitted while closing so recursive fork publication cannot be stranded.
#[derive(Debug)]
pub struct SubmissionAuthority {
    queue: Weak<RunQueueInner>,
    kernel: Weak<Kernel>,
    key: QueueKey,
    obligation: Option<DrainObligation>,
}

impl SubmissionAuthority {
    pub const fn thread_key(&self) -> ThreadKey {
        self.key.thread
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.key.generation
    }

    pub const fn is_active(&self) -> bool {
        self.obligation.is_some()
    }

    fn retire(&mut self) {
        if let Some(obligation) = self.obligation.take() {
            if let Some(queue) = self.queue.upgrade() {
                queue.clear_unpublished(self.key);
            }
            drop(obligation);
        }
    }

    pub fn rollover_exact(
        mut self,
        scheduler: &Scheduler,
        predecessor_thread: ThreadKey,
        predecessor_generation: ExecutionGeneration,
        successor_thread: ThreadKey,
        successor_generation: ExecutionGeneration,
    ) -> Result<Self, (RunQueueError, Self)> {
        let exact_successor = predecessor_generation
            .raw()
            .checked_add(1)
            .is_some_and(|next| next == successor_generation.raw());
        if !self.is_active()
            || self.key.thread != predecessor_thread
            || self.key.generation != predecessor_generation
            || predecessor_thread != successor_thread
            || !exact_successor
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        let Some(queue) = self.queue.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        let Some(kernel) = self.kernel.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        if !Arc::ptr_eq(&queue, &scheduler.queue.inner)
            || !Arc::ptr_eq(&kernel, &scheduler.kernel)
            || kernel
                .with_live_active_scheduler_thread(successor_thread, successor_generation, || ())
                .is_none()
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        self.retarget_unpublished_gate(&queue, successor_thread, successor_generation);
        self.key = QueueKey {
            thread: successor_thread,
            generation: successor_generation,
        };
        Ok(self)
    }

    /// Move an unpublished gate onto the successor key. A submission that has
    /// never been published owns no claimable row, and that stays true across
    /// a generation rollover or an exec replacement: the gate travels with the
    /// key rather than being silently left on the retired one.
    fn retarget_unpublished_gate(
        &self,
        queue: &Arc<RunQueueInner>,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) {
        queue.retarget_unpublished_gate(self.key, QueueKey { thread, generation });
    }

    pub fn park_exact(
        self,
        scheduler: &Scheduler,
        predecessor: ExecutionGeneration,
        successor: ExecutionGeneration,
    ) -> Result<Self, (RunQueueError, Self)> {
        let thread = self.thread_key();
        let mut authority =
            self.rollover_exact(scheduler, thread, predecessor, thread, successor)?;
        authority.retire();
        Ok(authority)
    }

    pub fn replace_exec_exact(
        mut self,
        scheduler: &Scheduler,
        predecessor_thread: ThreadKey,
        predecessor_generation: ExecutionGeneration,
        successor_thread: ThreadKey,
        successor_generation: ExecutionGeneration,
    ) -> Result<Self, (RunQueueError, Self)> {
        if !self.is_active()
            || self.key.thread != predecessor_thread
            || self.key.generation != predecessor_generation
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        let Some(queue) = self.queue.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        let Some(kernel) = self.kernel.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        if !Arc::ptr_eq(&queue, &scheduler.queue.inner)
            || !Arc::ptr_eq(&kernel, &scheduler.kernel)
            || kernel
                .with_live_active_scheduler_thread(successor_thread, successor_generation, || ())
                .is_none()
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        self.retarget_unpublished_gate(&queue, successor_thread, successor_generation);
        self.key = QueueKey {
            thread: successor_thread,
            generation: successor_generation,
        };
        Ok(self)
    }

    pub fn reactivate_exact(
        mut self,
        scheduler: &Scheduler,
        predecessor: ExecutionGeneration,
        successor: ExecutionGeneration,
    ) -> Result<Self, (RunQueueError, Self)> {
        if self.is_active()
            || self.generation() != predecessor
            || predecessor.raw().checked_add(1) != Some(successor.raw())
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        let Some(queue) = self.queue.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        let Some(kernel) = self.kernel.upgrade() else {
            return Err((RunQueueError::Closed, self));
        };
        if !Arc::ptr_eq(&queue, &scheduler.queue.inner)
            || !Arc::ptr_eq(&kernel, &scheduler.kernel)
            || kernel
                .with_live_active_scheduler_thread(self.thread_key(), successor, || ())
                .is_none()
        {
            return Err((RunQueueError::AuthorityMismatch, self));
        }
        let obligation = match queue.admit_authority() {
            Ok(obligation) => obligation,
            Err(error) => return Err((error, self)),
        };
        self.key.generation = successor;
        self.obligation = Some(obligation);
        Ok(self)
    }

    pub fn admit_descendant(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Self, RunQueueError> {
        if !self.is_active() {
            return Err(RunQueueError::AuthorityMismatch);
        }
        let kernel = self.kernel.upgrade().ok_or(RunQueueError::Closed)?;
        let queue = self.queue.upgrade().ok_or(RunQueueError::Closed)?;
        kernel
            .with_live_scheduler_descendant(
                self.key.thread,
                self.key.generation,
                thread,
                generation,
                || {
                    let key = QueueKey { thread, generation };
                    let obligation = queue.admit_unpublished_authority(key)?;
                    Ok(Self {
                        queue: Arc::downgrade(&queue),
                        kernel: Arc::downgrade(&kernel),
                        key,
                        obligation: Some(obligation),
                    })
                },
            )
            .unwrap_or(Err(RunQueueError::AuthorityMismatch))
    }

    pub fn admit_same_task_sibling(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Self, RunQueueError> {
        self.admit_related(thread, generation, |kernel, commit| {
            kernel.with_live_scheduler_same_task_sibling(
                self.key.thread,
                self.key.generation,
                thread,
                generation,
                commit,
            )
        })
    }

    pub fn admit_peer_root(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Self, RunQueueError> {
        self.admit_related(thread, generation, |kernel, commit| {
            kernel.with_live_scheduler_peer_root(
                self.key.thread,
                self.key.generation,
                thread,
                generation,
                commit,
            )
        })
    }

    fn admit_related(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
        validate: impl FnOnce(
            &Kernel,
            &mut dyn FnMut() -> Result<Self, RunQueueError>,
        ) -> Option<Result<Self, RunQueueError>>,
    ) -> Result<Self, RunQueueError> {
        if !self.is_active() {
            return Err(RunQueueError::AuthorityMismatch);
        }
        let kernel = self.kernel.upgrade().ok_or(RunQueueError::Closed)?;
        let queue = self.queue.upgrade().ok_or(RunQueueError::Closed)?;
        let mut commit = || {
            let key = QueueKey { thread, generation };
            let obligation = queue.admit_unpublished_authority(key)?;
            Ok(Self {
                queue: Arc::downgrade(&queue),
                kernel: Arc::downgrade(&kernel),
                key,
                obligation: Some(obligation),
            })
        };
        validate(&kernel, &mut commit).unwrap_or(Err(RunQueueError::AuthorityMismatch))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn publish(
        &self,
        scheduler: &Scheduler,
        thread: Arc<Thread>,
    ) -> Result<(), SchedulerError> {
        self.publish_row(scheduler, thread).map(|_| ())
    }

    #[cfg(any(test, feature = "test-support"))]
    fn publish_row(
        &self,
        scheduler: &Scheduler,
        thread: Arc<Thread>,
    ) -> Result<bool, SchedulerError> {
        self.publication_handle().publish_row(scheduler, thread)
    }

    /// A non-owning publication view of this authority: the exact queue and
    /// key it admitted, detached from the authority's admission lifetime so a
    /// holder can release the lock guarding the authority before it enters
    /// the scheduler. Publication takes the run-queue lock and consults every
    /// executor kick, which nest INSIDE the exec-retarget lock order; the
    /// handle exists so no caller has to publish from under an outer lock.
    pub fn publication_handle(&self) -> SubmissionPublication {
        SubmissionPublication {
            queue: Weak::clone(&self.queue),
            key: self.key,
        }
    }
}

/// See [`SubmissionAuthority::publication_handle`].
pub struct SubmissionPublication {
    queue: Weak<RunQueueInner>,
    key: QueueKey,
}

impl SubmissionPublication {
    /// Publish the exact `(thread, generation)` row this authority admitted.
    ///
    /// The run queue is keyed by that exact pair and coalesces by it, so a
    /// row that is already queued IS this publication's row: a wake and an
    /// activation assert the same fact about the same generation, and
    /// `Scheduler::wake` has always reported the second one as
    /// `WakeDisposition::Coalesced` rather than an error. Publication says
    /// the same thing.
    ///
    /// This used to reject a coalesce. The child (or exec successor) is
    /// published to the Kernel as runnable BEFORE its dormant submission is
    /// activated, so any real producer that wakes it in that window queues
    /// the row first; the activation then found "its own" row and failed,
    /// and every production caller lowers an activation failure into a
    /// guest-fatal `TrapError`. That killed a live `cpython-importlib`
    /// guest process mid-run with exit `127`.
    pub fn publish(
        &self,
        scheduler: &Scheduler,
        thread: Arc<Thread>,
    ) -> Result<(), SchedulerError> {
        self.publish_row(scheduler, thread).map(|_| ())
    }

    fn publish_row(
        &self,
        scheduler: &Scheduler,
        thread: Arc<Thread>,
    ) -> Result<bool, SchedulerError> {
        let queue = self.queue.upgrade().ok_or(RunQueueError::Closed)?;
        let exact = scheduler
            .kernel
            .exact_thread_for_scheduler(self.key.thread)
            .ok_or(SchedulerError::UnknownThread)?;
        if !Arc::ptr_eq(&queue, &scheduler.queue.inner)
            || !Arc::ptr_eq(&exact, &thread)
            || thread.key() != self.key.thread
            || thread.execution_state().generation() != Some(self.key.generation)
        {
            return Err(RunQueueError::AuthorityMismatch.into());
        }
        scheduler
            .publish_exact(thread, self.key)
            .map_err(Into::into)
    }
}

impl Drop for SubmissionAuthority {
    fn drop(&mut self) {
        self.retire();
    }
}

/// The default policy's CPU count: what a carrier's guest sees until that
/// carrier's kernel publishes the count of its installed policy
/// ([`crate::kernel::Kernel::publish_guest_cpu_count`]).
///
/// This is `host_facts::logical_cpu_count()` (on macOS the performance-core
/// count) clamped to the run queue's fixed per-CPU lane width.
pub fn default_guest_cpu_count() -> usize {
    carrick_hal::GuestCpuCount::clamped(crate::host_facts::logical_cpu_count()).get()
}

/// The count a render context carries, or the default policy's count for a
/// context that serves no carrier (a native caller, a reference model).
pub(crate) fn carried_guest_cpu_count(carried: Option<carrick_hal::GuestCpuCount>) -> usize {
    carried.map_or_else(default_guest_cpu_count, carrick_hal::GuestCpuCount::get)
}

#[derive(Debug)]
pub struct RunQueue {
    inner: Arc<RunQueueInner>,
}

impl Default for RunQueue {
    fn default() -> Self {
        Self::new(
            Arc::new(GuestCpuPolicy::new(default_guest_cpu_count())),
            Arc::new(AtomicU64::new(1)),
        )
    }
}

impl RunQueue {
    pub(crate) fn new(policy: Arc<dyn SchedulingPolicy>, event_sequence: Arc<AtomicU64>) -> Self {
        let ncpu = policy.cpu_count().clamp(1, carrick_hal::MAX_GUEST_CPUS);
        let cpus: Vec<Arc<GuestCpu>> = (0..ncpu)
            .map(|index| Arc::new(GuestCpu::new(GuestCpuId::new(index as u32))))
            .collect();
        let keys = (0..RunQueueInner::QUEUED_SHARDS)
            .map(|_| Mutex::new(QueueKeyShard::default()))
            .collect();
        Self {
            inner: Arc::new_cyclic(|self_weak| RunQueueInner {
                state: Mutex::new(RunQueueState::default()),
                changed: Condvar::new(),
                lifecycle: AtomicU8::new(QueueLifecycle::Open as u8),
                handoff_slots: AtomicUsize::new(0),
                wake_admissions: AtomicU64::new(0),
                control_epoch: AtomicU64::new(0),
                claimed: AtomicUsize::new(0),
                claim_boundaries: AtomicU64::new(0),
                total_queued: AtomicUsize::new(0),
                host_queued: AtomicUsize::new(0),
                #[cfg(test)]
                steal_scan_visits: AtomicUsize::new(0),
                active_authorities: AtomicUsize::new(0),
                drain_work: Arc::new(DrainWork::default()),
                self_weak: self_weak.clone(),
                close_epoch: AtomicU64::new(0),
                keys,
                online: (0..ncpu).map(|_| AtomicUsize::new(0)).collect(),
                cpus,
                policy,
                event_sequence,
                zone_adopt: Mutex::new(BTreeMap::new()),
                guest_idle_waker: std::sync::OnceLock::new(),
                #[cfg(any(test, feature = "test-support"))]
                close_census_gate: Mutex::new(None),
                #[cfg(any(test, feature = "test-support"))]
                post_unpark_epoch_gate: Mutex::new(None),
                #[cfg(test)]
                close_observation_gate: Mutex::new(None),
                #[cfg(test)]
                root_admission_gate: Mutex::new(None),
                #[cfg(any(test, feature = "test-support"))]
                close_started_gate: Mutex::new(None),
                #[cfg(any(test, feature = "test-support"))]
                pre_park_gate: Mutex::new(None),
                #[cfg(test)]
                flush_publication_gate: Mutex::new(None),
                #[cfg(test)]
                host_park_gate: Mutex::new(None),
            }),
        }
    }

    /// Remove one exact row because its generation has been terminally
    /// retired. This is also the only place a gate is lifted without a
    /// publication: the Kernel will refuse to queue the generation again, so
    /// neither the admission gate nor the pre-publication reservation has
    /// anything left to guard, and leaving them would leak one entry per
    /// failed submission.
    fn remove_exact(&self, key: QueueKey) -> bool {
        for cpu in &self.inner.cpus {
            let mut local = cpu.state.lock();
            let Some(index) = local.rows.iter().position(|row| row.key == key) else {
                continue;
            };
            let row = local.rows.remove(index);
            {
                let mut shard = self.inner.shard(key).lock();
                shard.queued.remove(&key);
                RunQueueInner::retire_gates(&mut shard, key);
            }
            cpu.depth.store(local.rows.len(), Ordering::Release);
            self.inner.host_queued.fetch_sub(1, Ordering::SeqCst);
            drop(local);
            drop(row);
            return true;
        }
        // A row the guest schedules is on no CPU queue but counted; its
        // service record is discarded when an executor reaches it.
        {
            let mut shard = self.inner.shard(key).lock();
            if let Some(row) = shard.zone_held.remove(&key) {
                shard.queued.remove(&key);
                RunQueueInner::retire_gates(&mut shard, key);
                drop(shard);
                drop(row);
                return true;
            }
        }
        // A row deferred behind a gate is on no CPU queue and was never
        // counted, so removing it touches only the shard.
        let mut shard = self.inner.shard(key).lock();
        let held = shard.deferred.remove(&key).is_some();
        if held {
            shard.queued.remove(&key);
        }
        RunQueueInner::retire_gates(&mut shard, key);
        drop(shard);
        if held {
            self.inner.settle_close_if_closing();
        }
        held
    }

    fn admit_root(
        &self,
        kernel: &Arc<Kernel>,
        key: QueueKey,
    ) -> Result<SubmissionAuthority, RunQueueError> {
        #[cfg(test)]
        if let Some(gate) = {
            let configured = self.inner.root_admission_gate.lock();
            configured.clone()
        } {
            gate.wait();
            gate.wait();
        }
        let state = self.inner.state.lock();
        if state.lifecycle != QueueLifecycle::Open
            || self.inner.wake_admissions.load(Ordering::Acquire) & RunQueueInner::CLOSING_BIT != 0
        {
            return Err(RunQueueError::SubmissionRejected);
        }
        let obligation = self.inner.admit_authority_locked(&state)?;
        drop(state);
        self.inner.mark_unpublished(key);
        Ok(SubmissionAuthority {
            queue: Arc::downgrade(&self.inner),
            kernel: Arc::downgrade(kernel),
            key,
            obligation: Some(obligation),
        })
    }

    /// Claim one row for `executor`.
    ///
    /// A bound executor is an `M` running one `P` for the carrier's life: it
    /// serves its own CPU's queue, steals from the longest other queue when
    /// its own is empty, and otherwise parks on ITS OWN condvar. No carrier
    /// mutex is taken while the queue is open, and a wake signals exactly one
    /// CPU, so there is no herd.
    fn take_row(
        &self,
        executor: &ExecutorRegistration,
        auditors: Option<&crate::observe::AuditorChain>,
    ) -> Result<ClaimedRow, RunQueueError> {
        loop {
            if executor.in_host_wait() {
                return Err(RunQueueError::ExecutorBusy);
            }
            if executor.is_spare() {
                self.park_spare(executor)?;
            }
            match self.take_row_bound(executor, auditors, false, None)? {
                BoundTake::Row(row) => return Ok(row),
                BoundTake::Released | BoundTake::WouldPark => {}
            }
        }
    }

    /// [`Self::take_row`] that returns `None` where it would park: an
    /// executor that waits in the guest (EL1 plan 1d) parks there instead.
    fn try_take_row(
        &self,
        executor: &ExecutorRegistration,
        auditors: Option<&crate::observe::AuditorChain>,
        before: Option<QueueOrder>,
    ) -> Result<Option<ClaimedRow>, RunQueueError> {
        loop {
            if executor.in_host_wait() {
                return Err(RunQueueError::ExecutorBusy);
            }
            if executor.is_spare() {
                self.park_spare(executor)?;
            }
            match self.take_row_bound(executor, auditors, true, before)? {
                BoundTake::Row(row) => return Ok(Some(row)),
                BoundTake::Released => {}
                BoundTake::WouldPark => return Ok(None),
            }
        }
    }

    fn take_row_bound(
        &self,
        executor: &ExecutorRegistration,
        auditors: Option<&crate::observe::AuditorChain>,
        nonblocking: bool,
        before: Option<QueueOrder>,
    ) -> Result<BoundTake, RunQueueError> {
        let index = executor
            .bound_cpu()
            .map(|cpu| cpu.as_usize())
            .unwrap_or(0)
            .min(self.inner.cpus.len().saturating_sub(1));
        let cpu = Arc::clone(&self.inner.cpus[index]);
        // Exactly one announcement per executor, released by the guard on
        // every path out of the idle state including the early returns, or
        // carried across `wait_in_guest` until the next scan or claim.
        let mut idle = IdleAnnouncement::resume_or_new(&cpu, executor, &self.inner);
        loop {
            let transferred = executor.placement.lock().slot.is_some();
            if transferred && self.inner.release_handoff(executor.id, true) {
                return Ok(BoundTake::Released);
            }
            if executor.flush_requested() {
                return Err(RunQueueError::FlushRequested);
            }
            let control_epoch = self.inner.control_epoch.load(Ordering::Acquire);
            if executor
                .control_observation_epoch
                .swap(control_epoch, Ordering::AcqRel)
                != control_epoch
            {
                return Err(RunQueueError::ControlPoked);
            }

            // Enrol before observing close readiness. Its final decrement
            // either makes observe_close return Closed or changes this ticket
            // before the condvar predicate; it cannot be lost between them.
            let ticket = {
                let local = cpu.state.lock();
                local.wake_ticket
            };
            if let Some(row) = self.inner.pop_local(&cpu, before) {
                return Ok(BoundTake::Row(self.claim_taken(&mut idle, cpu.id, row)));
            }
            if before.is_none()
                && let Some(row) = self.inner.try_steal(cpu.id)
            {
                return Ok(BoundTake::Row(self.claim_taken(&mut idle, cpu.id, row)));
            }

            if self.inner.lifecycle() != QueueLifecycle::Open
                && let Some(error) = self.observe_close(executor)
            {
                return Err(error);
            }

            // Announce idleness BEFORE the last scan, so a publisher that
            // posts to another CPU either sees this executor (and bumps the
            // ticket, which the pre-park re-check below observes) or stored
            // its row before the announcement was visible (and the scan finds
            // it).
            idle.announce();
            // Sample the CPU wake ticket before this ownership recheck. A
            // returning owner either wins here or changes the ticket before
            // the final park predicate. Never lock lifecycle under cpu.state.
            let transferred = executor.placement.lock().slot.is_some();
            if transferred && self.inner.release_handoff(executor.id, true) {
                return Ok(BoundTake::Released);
            }
            if let Some(row) = self.inner.pop_local(&cpu, before).or_else(|| {
                if before.is_none() {
                    self.inner.try_steal(cpu.id)
                } else {
                    None
                }
            }) {
                return Ok(BoundTake::Row(self.claim_taken(&mut idle, cpu.id, row)));
            }

            #[cfg(any(test, feature = "test-support"))]
            if let Some((arrived, resume)) = self.inner.pre_park_gate.lock().take() {
                arrived.wait();
                resume.wait();
            }

            if nonblocking {
                // The caller waits in the guest, where a wake reaches it by
                // `wake_from_guest_idle`; keep the idle announcement on `cpu`
                // until it re-scans or claims work.
                idle.park_in_guest(executor);
                return Ok(BoundTake::WouldPark);
            }
            let mut local = cpu.state.lock();
            if !local.rows.is_empty() || local.wake_ticket != ticket {
                drop(local);
                // Stay announced: this executor is going straight back round
                // the scan, and dropping the announcement here would make the
                // CPU look busy to a placement taken in that window.
                continue;
            }
            local.waiters = local.waiters.checked_add(1).unwrap_or_else(|| {
                carrick_fatal!("kernel::run_queue", "waiters overflow in take_row");
            });
            let park_epoch = local.close_epoch;
            // The executor is about to sleep with no row: report the park on
            // the REAL guest CPU it serves, so an auditor reading the pair
            // (claimed, parked) sees the same CPU identity the guest does.
            if let Some(auditors) = auditors {
                auditors.executor_parked(executor.id, cpu.id, None);
            }
            crate::el1_zone::count_host_executor_park();
            while local.rows.is_empty()
                && local.wake_ticket == ticket
                && self.inner.lifecycle() != QueueLifecycle::Closed
                && !executor.flush_requested()
            {
                #[cfg(test)]
                if let Some(parked) = self.inner.host_park_gate.lock().take() {
                    parked.send(()).unwrap();
                }
                cpu.idle_condvar.wait(&mut local);
            }
            local.waiters = local.waiters.checked_sub(1).unwrap_or_else(|| {
                carrick_fatal!("kernel::run_queue", "waiters underflow in take_row");
            });
            let observed_close_epoch = local.close_epoch;
            if observed_close_epoch != park_epoch {
                executor
                    .close_observation_epoch
                    .store(observed_close_epoch, Ordering::Release);
            }
            let flush_requested = executor.flush_requested();
            drop(local);
            if flush_requested {
                return Err(RunQueueError::FlushRequested);
            }
            #[cfg(any(test, feature = "test-support"))]
            if let Some(gate) = self.inner.post_unpark_epoch_gate.lock().clone() {
                let _ = gate.send(());
            }
        }
    }

    /// Leave the idle state with a row in hand, continuing the wake chain.
    ///
    /// An executor that was woken (or had announced itself idle) consumed a
    /// nudge. If it takes a row and work is still queued anywhere, the nudge
    /// it consumed has to be replaced or that work waits for an unrelated
    /// event — so it hands one on to the next idle CPU before it runs.
    fn claim_taken(
        &self,
        idle: &mut IdleAnnouncement,
        cpu: GuestCpuId,
        row: ClaimedRow,
    ) -> ClaimedRow {
        if idle.is_held() {
            // Release BEFORE reading the queue total. The two are `SeqCst`
            // and so is `enqueue`'s (`total_queued` add, then idle load):
            // either the publisher still sees this executor idle and nudges
            // it, or this executor already sees the publisher's row and hands
            // the nudge on. One of the two always fires, so a row cannot be
            // left runnable with every other executor parked.
            idle.release();
            self.inner.propagate_wake(cpu);
        }
        row
    }

    /// The closing arm of a claim: pay this executor's close observation once
    /// the queue has drained, or report the queue closed. `None` means the
    /// queue is closing but not drained, so the caller parks normally and is
    /// nudged again by whichever decrement drains it.
    fn observe_close(&self, executor: &ExecutorRegistration) -> Option<RunQueueError> {
        let mut state = self.inner.state.lock();
        self.inner.maybe_finish_close(&mut state);
        if state.lifecycle == QueueLifecycle::Closed {
            return Some(RunQueueError::Closed);
        }
        if state.lifecycle == QueueLifecycle::Closing && self.inner.drain_ready() {
            if executor.close_observation_epoch.swap(0, Ordering::AcqRel) != 0 {
                #[cfg(test)]
                let observation_gate = {
                    let configured = self.inner.close_observation_gate.lock();
                    configured.clone()
                };
                #[cfg(test)]
                if let Some(gate) = observation_gate {
                    drop(state);
                    gate.wait();
                    state = self.inner.state.lock();
                }
                state.closed_waiter_observations = state
                    .closed_waiter_observations
                    .checked_add(1)
                    .unwrap_or_else(|| {
                        carrick_fatal!(
                            "kernel::run_queue",
                            "closed_waiter_observations overflow in observe_close"
                        );
                    });
                self.inner.maybe_finish_close(&mut state);
            }
            return Some(RunQueueError::Closed);
        }
        None
    }

    /// An unbound `M` parks until it can acquire a relinquished slot, or until
    /// a control, residency-flush, or close request needs servicing.
    ///
    /// Before it first sleeps it gives up the zone slot its vCPU drove
    /// ([`ExecutorKick::parking_spare`], outside the lock: settling what was
    /// queued there may publish rows), then rechecks everything.
    fn park_spare(&self, executor: &ExecutorRegistration) -> Result<(), RunQueueError> {
        let mut state = self.inner.state.lock();
        let mut slot_released = false;
        loop {
            if executor.flush_requested() {
                return Err(RunQueueError::FlushRequested);
            }
            let control_epoch = self.inner.control_epoch.load(Ordering::Acquire);
            if executor
                .control_observation_epoch
                .swap(control_epoch, Ordering::AcqRel)
                != control_epoch
            {
                return Err(RunQueueError::ControlPoked);
            }
            if executor.bound_cpu().is_some() || self.inner.claim_handoff(&mut state, executor) {
                return Ok(());
            }
            self.inner.maybe_finish_close(&mut state);
            if state.lifecycle == QueueLifecycle::Closed {
                return Err(RunQueueError::Closed);
            }
            if state.lifecycle == QueueLifecycle::Closing && self.inner.drain_ready() {
                if executor.close_observation_epoch.swap(0, Ordering::AcqRel) != 0 {
                    state.closed_waiter_observations = state
                        .closed_waiter_observations
                        .checked_add(1)
                        .unwrap_or_else(|| {
                            carrick_fatal!(
                                "kernel::run_queue",
                                "closed_waiter_observations overflow in park_spare"
                            );
                        });
                    self.inner.maybe_finish_close(&mut state);
                }
                return Err(RunQueueError::Closed);
            }
            if !slot_released {
                slot_released = true;
                parking_lot::MutexGuard::unlocked(&mut state, || executor.kick.parking_spare());
                continue;
            }
            state.spare_waiters = state.spare_waiters.checked_add(1).unwrap_or_else(|| {
                carrick_fatal!("kernel::run_queue", "spare_waiters overflow in park_spare");
            });
            let close_epoch = state.close_epoch;
            if !executor.flush_requested() {
                self.inner.changed.wait(&mut state);
            }
            state.spare_waiters = state.spare_waiters.checked_sub(1).unwrap_or_else(|| {
                carrick_fatal!("kernel::run_queue", "spare_waiters underflow in park_spare");
            });
            if state.close_epoch != close_epoch {
                executor
                    .close_observation_epoch
                    .store(state.close_epoch, Ordering::Release);
            }
            if executor.flush_requested() {
                return Err(RunQueueError::FlushRequested);
            }
        }
    }

    pub(crate) fn take(
        &self,
        executor: &ExecutorRegistration,
        recorder: Option<&dyn DiscardRecorder>,
        auditors: Option<&crate::observe::AuditorChain>,
    ) -> Result<QueueClaim, RunQueueError> {
        loop {
            let row = self.take_row(executor, auditors)?;
            if let Some(claim) = self.claim_row(executor, row, recorder, auditors) {
                return Ok(claim);
            }
        }
    }

    /// [`Self::take`] that returns `None` where it would park.
    pub(crate) fn try_take(
        &self,
        executor: &ExecutorRegistration,
        recorder: Option<&dyn DiscardRecorder>,
        auditors: Option<&crate::observe::AuditorChain>,
    ) -> Result<Option<QueueClaim>, RunQueueError> {
        self.try_take_before(executor, recorder, auditors, None)
    }

    fn try_take_before(
        &self,
        executor: &ExecutorRegistration,
        recorder: Option<&dyn DiscardRecorder>,
        auditors: Option<&crate::observe::AuditorChain>,
        before: Option<QueueOrder>,
    ) -> Result<Option<QueueClaim>, RunQueueError> {
        loop {
            let Some(row) = self.try_take_row(executor, auditors, before)? else {
                return Ok(None);
            };
            if let Some(claim) = self.claim_row(executor, row, recorder, auditors) {
                return Ok(Some(claim));
            }
        }
    }

    /// Claim the held row of exact `key` (EL1 plan 1d: the thread a service
    /// record names, or one its executor adopts). `None`: the row is gone
    /// (the generation retired) or no longer claimable.
    pub(crate) fn take_zone(
        &self,
        executor: &ExecutorRegistration,
        key: QueueKey,
        recorder: Option<&dyn DiscardRecorder>,
        auditors: Option<&crate::observe::AuditorChain>,
    ) -> Option<QueueClaim> {
        executor.leave_guest_idle(&self.inner);
        let row = self.inner.take_zone_row(key)?;
        self.claim_row(executor, row, recorder, auditors)
    }

    /// Validate a row taken off a queue and claim its thread's lease. `None`:
    /// the row was stale and is discarded (its claim finished).
    fn claim_row(
        &self,
        executor: &ExecutorRegistration,
        row: ClaimedRow,
        recorder: Option<&dyn DiscardRecorder>,
        auditors: Option<&crate::observe::AuditorChain>,
    ) -> Option<QueueClaim> {
        let ClaimedRow { row, obligation } = row;
        let observed_state = row.thread.execution_diagnostic();
        if row.thread.key() != row.key.thread
            || row.thread.execution_state().generation() != Some(row.key.generation)
            || !matches!(
                row.thread.execution_state(),
                super::objects::ThreadExecutionState::Runnable { .. }
            )
        {
            if let Some(recorder) = recorder {
                recorder.record_discard(
                    executor.id,
                    row.key.thread,
                    row.key.generation,
                    observed_state,
                    "stale_row_generation_or_state_mismatch".to_owned(),
                );
            }
            // A discarded row is a wake that never reaches its target, so
            // it is reported on the SAME auditor surface as a rejected
            // wake. The `DiscardRecorder` stays: it is the diagnostic
            // transcript, while this is the invariant surface.
            if let Some(auditors) = auditors {
                auditors.wake_rejected(
                    row.thread.task_key(),
                    crate::observe::WakeRejectionReason::StaleGeneration,
                );
            }
            return None;
        }
        let cpu = executor.bound_cpu().unwrap_or(GuestCpuId::new(0));
        let lease = match row.thread.claim_runnable_on_cpu(executor.id, cpu) {
            Ok(lease) if lease.generation() == row.key.generation => lease,
            Ok(lease) => {
                let lease_generation = lease.generation();
                if let Some(recorder) = recorder {
                    recorder.record_discard(
                        executor.id,
                        row.key.thread,
                        row.key.generation,
                        observed_state,
                        format!("lease_generation_mismatch (lease={lease_generation:?})"),
                    );
                }
                drop(lease);
                if let Some(auditors) = auditors {
                    auditors.wake_rejected(
                        row.thread.task_key(),
                        crate::observe::WakeRejectionReason::StaleGeneration,
                    );
                }
                return None;
            }
            Err(ThreadExecutionError::AffinityExcluded { .. }) => {
                // The row was placed before its mask changed. This is the
                // same runnable generation, so republish it using current
                // affinity before releasing the accounted claim. A concurrent
                // wake coalesces normally; it must never become a discarded
                // or stranded task merely because its placement changed.
                let _ = self.inner.enqueue(row, true, None);
                return None;
            }
            Err(error) => {
                if let Some(recorder) = recorder {
                    recorder.record_discard(
                        executor.id,
                        row.key.thread,
                        row.key.generation,
                        observed_state,
                        format!("claim_error: {error}"),
                    );
                }
                return None;
            }
        };
        Some(QueueClaim {
            row,
            lease,
            obligation,
        })
    }

    pub fn close(&self) {
        self.inner.begin_close();
        let mut state = self.inner.state.lock();
        if state.lifecycle == QueueLifecycle::Open {
            self.inner
                .publish_lifecycle(&mut state, QueueLifecycle::Closing);
            state.close_epoch = state.close_epoch.checked_add(1).unwrap_or_else(|| {
                carrick_fatal!("kernel::run_queue", "close_epoch overflow in close");
            });
            let epoch = state.close_epoch;
            self.inner.close_epoch.store(epoch, Ordering::Release);
            let mut expected = state.spare_waiters;
            for cpu in &self.inner.cpus {
                let mut local = cpu.state.lock();
                expected += local.waiters;
                local.close_epoch = epoch;
            }
            #[cfg(any(test, feature = "test-support"))]
            let close_census_gate = self.inner.close_census_gate.lock().take();
            #[cfg(any(test, feature = "test-support"))]
            if let Some((arrived, resume)) = close_census_gate {
                let _ = arrived.send(());
                let _ = resume.recv_timeout(std::time::Duration::from_secs(5));
            }
            state.close_waiters_expected = expected;
        }
        #[cfg(any(test, feature = "test-support"))]
        let close_started_gate = self.inner.close_started_gate.lock().clone();
        self.inner.maybe_finish_close(&mut state);
        self.inner.changed.notify_all();
        drop(state);
        self.inner.nudge_all_cpus();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(gate) = close_started_gate {
            gate.wait();
        }
    }

    pub fn wait_closed(&self) {
        let mut state = self.inner.state.lock();
        while state.lifecycle != QueueLifecycle::Closed {
            self.inner.changed.wait(&mut state);
        }
    }

    fn retire_executor(&self, executor: &ExecutorRegistration) {
        executor.clear_guest_idle();
        if executor.close_observation_epoch.swap(0, Ordering::AcqRel) == 0 {
            return;
        }
        let mut state = self.inner.state.lock();
        state.closed_waiter_observations = state
            .closed_waiter_observations
            .checked_add(1)
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "kernel::run_queue",
                    "closed_waiter_observations overflow in retire_executor"
                );
            });
        self.inner.maybe_finish_close(&mut state);
        self.inner.changed.notify_all();
    }

    fn len(&self) -> usize {
        self.inner.total_queued.load(Ordering::SeqCst)
    }

    fn load_of(&self, cpu: GuestCpuId) -> CpuLoad {
        self.inner.cpu_load(cpu)
    }

    /// Executors parked right now, across every CPU plus the spare pool,
    /// counted from a state guard the CALLER already holds.
    ///
    /// The count needs `spare_waiters`, which lives in the run-queue state, so
    /// it takes the guard as an argument instead of locking. Locking here was
    /// only ever safe for a caller that did not already hold the state, and
    /// that rule lived in prose: `close` obeyed it by open-coding the sum,
    /// while `scheduler_summary` locked the state and then called this, re-
    /// entering a non-reentrant `parking_lot::Mutex` and deadlocking its own
    /// thread while holding the lock the whole carrier drains through. Taking
    /// `&RunQueueState` makes that call unwritable.
    #[cfg(any(test, feature = "test-support"))]
    fn waiter_count_locked(&self, state: &RunQueueState) -> usize {
        let cpu_waiters: usize = self
            .inner
            .cpus
            .iter()
            .map(|cpu| cpu.state.lock().waiters)
            .sum();
        cpu_waiters + state.spare_waiters
    }

    /// The same census for a reader that must never block: the kernel-debug
    /// endpoint and the post-mortem abort sink.
    ///
    /// Those two exist to describe a carrier that is already stuck, so joining
    /// the queue behind whoever holds a run-queue lock turns the instrument
    /// into a second casualty — measured on `test_compile`, where the abort
    /// sink could not fire at all. Every lock is taken with `try_lock` and a
    /// contended read is reported as [`WaiterCensus::RunQueueLocked`], never
    /// waited on and never a silent zero.
    fn try_waiter_census(&self) -> WaiterCensus {
        let mut total = 0usize;
        for cpu in &self.inner.cpus {
            let Some(local) = cpu.state.try_lock() else {
                return WaiterCensus::RunQueueLocked;
            };
            total += local.waiters;
        }
        let Some(state) = self.inner.state.try_lock() else {
            return WaiterCensus::RunQueueLocked;
        };
        WaiterCensus::Exact(total + state.spare_waiters)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn closed_waiter_observations(&self) -> usize {
        self.inner.state.lock().closed_waiter_observations
    }

    #[cfg(test)]
    fn active_authority_count(&self) -> usize {
        self.inner.active_authorities.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn drain_ready_for_test(&self) -> bool {
        self.inner.drain_ready()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn install_pre_park_gate(
        &self,
        arrived: Arc<std::sync::Barrier>,
        resume: Arc<std::sync::Barrier>,
    ) {
        *self.inner.pre_park_gate.lock() = Some((arrived, resume));
    }

    #[cfg(test)]
    fn install_close_observation_gate(&self, gate: Arc<std::sync::Barrier>) {
        *self.inner.close_observation_gate.lock() = Some(gate);
    }

    #[cfg(test)]
    fn install_root_admission_gate(&self, gate: Arc<std::sync::Barrier>) {
        *self.inner.root_admission_gate.lock() = Some(gate);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn install_close_census_gate(
        &self,
        arrived: std::sync::mpsc::Sender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    ) {
        *self.inner.close_census_gate.lock() = Some((arrived, resume));
    }

    #[cfg(any(test, feature = "test-support"))]
    fn install_post_unpark_epoch_gate(&self, gate: std::sync::mpsc::Sender<()>) {
        *self.inner.post_unpark_epoch_gate.lock() = Some(gate);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn install_close_started_gate(&self, gate: Arc<std::sync::Barrier>) {
        *self.inner.close_started_gate.lock() = Some(gate);
    }
}

pub struct QueueClaim {
    row: QueueRow,
    lease: ThreadExecutionLease,
    obligation: DrainObligation,
}

pub struct RunnableThread {
    thread: Arc<Thread>,
    key: QueueKey,
    binding: ExecutorBinding,
    lease: Option<ThreadExecutionLease>,
    queue: Weak<RunQueueInner>,
    claim: Option<DrainObligation>,
    /// The guest CPU this claim runs on. This is the SAME value published to
    /// the thread's `last_cpu` and read back by the guest through
    /// `sched_getcpu`, so an observer that reports it is reporting the guest's
    /// own answer rather than a host executor index.
    guest_cpu: GuestCpuId,
}

impl std::fmt::Debug for RunnableThread {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunnableThread")
            .field("key", &self.key)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl RunnableThread {
    pub const fn thread_key(&self) -> ThreadKey {
        self.key.thread
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.key.generation
    }

    pub const fn executor(&self) -> ExecutorId {
        self.binding.executor
    }

    /// The guest CPU this claim runs on — the guest's own answer, not a host
    /// executor index.
    pub const fn guest_cpu(&self) -> GuestCpuId {
        self.guest_cpu
    }

    pub const fn executor_epoch(&self) -> u64 {
        self.binding.executor_epoch
    }

    pub const fn binding(&self) -> ExecutorBinding {
        self.binding
    }

    pub fn lease(&self) -> &ThreadExecutionLease {
        self.lease.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runnable_thread",
                "missing execution lease in RunnableThread::lease"
            );
        })
    }

    #[cfg(test)]
    #[track_caller]
    fn expect_test<T>(opt: Option<T>, msg: &str) -> T {
        assert!(opt.is_some(), "{msg}");
        match opt {
            Some(val) => val,
            None => unreachable!(),
        }
    }

    #[cfg(test)]
    pub(crate) fn lease_mut(&mut self) -> &mut ThreadExecutionLease {
        Self::expect_test(
            self.lease.as_mut(),
            "missing execution lease in RunnableThread::lease_mut",
        )
    }

    pub fn thread(&self) -> &Arc<Thread> {
        &self.thread
    }

    pub fn take_lease(&mut self) -> ThreadExecutionLease {
        self.lease.take().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runnable_thread",
                "missing execution lease in RunnableThread::take_lease"
            );
        })
    }

    pub fn restore_lease(
        &mut self,
        lease: ThreadExecutionLease,
    ) -> Result<(), (ThreadExecutionError, ThreadExecutionLease)> {
        if self.lease.is_some()
            || lease.generation() != self.key.generation
            || lease.executor() != self.binding.executor
            || lease.executor_epoch() != self.binding.executor_epoch
        {
            return Err((
                ThreadExecutionError::StaleLease {
                    generation: lease.generation(),
                    executor: lease.executor(),
                    executor_epoch: lease.executor_epoch(),
                },
                lease,
            ));
        }
        self.lease = Some(lease);
        Ok(())
    }

    fn finish_claim(&mut self) {
        drop(self.claim.take());
    }
}

/// The `HVPSETTLE` sub-step code for a thread execution state, offset into the
/// `claim-dropped-unsettled/<state>` range.
fn stranded_claim_state_code(state: ThreadExecutionState) -> i32 {
    9 + match state {
        ThreadExecutionState::Runnable { .. } => 1,
        ThreadExecutionState::Blocked {
            reason: BlockedReason::ChildState,
            ..
        } => 2,
        ThreadExecutionState::Blocked {
            reason: BlockedReason::HostWait,
            ..
        } => 3,
        ThreadExecutionState::Exited { .. } => 4,
        ThreadExecutionState::Failed { .. } => 5,
        ThreadExecutionState::Running { .. } => 6,
        ThreadExecutionState::SwitchingOut { .. } => 7,
        ThreadExecutionState::Uninitialized => 8,
    }
}

impl Drop for RunnableThread {
    fn drop(&mut self) {
        // A claim released here rather than by a settlement is the stranded
        // shape: nothing publishes the thread's process job and nothing
        // re-queues it, so the graph goes quiet with the row frozen in
        // whatever state `begin_switch_out` last wrote. Record it before the
        // count drops so a post-mortem names the strand instead of showing an
        // unexplained gap after `HVPEXEC_BOUNDARY`.
        if self.claim.is_some() {
            crate::event_ring::rec_hvpatch_settle_step(
                self.key.thread.tid.raw(),
                self.key.generation.raw(),
                stranded_claim_state_code(self.thread.execution_state()),
            );
        }
        self.finish_claim();
    }
}

#[derive(Debug)]
enum WakeAction {
    Queue {
        thread: Arc<Thread>,
        key: QueueKey,
        closing_authorized: bool,
    },
    Kick(ExecutorKickToken),
    Pending,
}

#[derive(Debug)]
struct PendingWake {
    action: WakeAction,
    _admission: WakeAdmission,
}

#[derive(Default)]
struct ExecutorDeathVerdict {
    death: Option<ExecutorDeath>,
    observers: Vec<Arc<dyn ExecutorDeathObserver>>,
}

pub struct Scheduler {
    kernel: Arc<Kernel>,
    queue: RunQueue,
    executors: Arc<ExecutorDirectory>,
    preemption: Arc<Mutex<PreemptionState>>,
    preemption_condvar: Arc<Condvar>,
    #[cfg(any(test, feature = "test-support"))]
    preemption_wait_observer: Mutex<Option<std::sync::mpsc::Sender<Option<Instant>>>>,
    snapshot_count: AtomicU64,
    generation_transition: Mutex<()>,
    generation_observer: Mutex<Option<Arc<dyn SchedulerGenerationObserver>>>,
    discard_recorder: Mutex<Option<Arc<dyn DiscardRecorder>>>,
    /// The first executor death, the carrier's terminal verdict, and the
    /// run waits that apply it.
    executor_death: Mutex<ExecutorDeathVerdict>,
    #[cfg(test)]
    continuation_settlement_barriers:
        Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Scheduler")
            .field("queued", &self.queue.len())
            .field("need_resched", &self.need_resched())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
struct ResidencyCandidate {
    executor: ExecutorId,
    /// The observed residency: a verdict applies only while this exact
    /// residency is still the executor's (#4142 review P0-4).
    ticket: preemption::DemandTicket,
    cpu: GuestCpuId,
    start: Instant,
    thread: SchedThreadId,
    process: SchedProcessId,
}

impl Scheduler {
    pub fn new(kernel: Arc<Kernel>) -> Self {
        let ncpu = kernel.guest_cpu_count();
        Self::new_with_policy(kernel, Arc::new(GuestCpuPolicy::new(ncpu)))
    }

    pub fn new_with_policy(kernel: Arc<Kernel>, policy: Arc<dyn SchedulingPolicy>) -> Self {
        Self::new_with_policy_and_clock(kernel, policy, Arc::new(HostMonotonicClock))
    }

    pub fn new_with_policy_and_clock(
        kernel: Arc<Kernel>,
        policy: Arc<dyn SchedulingPolicy>,
        clock: Arc<dyn MonotonicClock>,
    ) -> Self {
        let event_sequence = Arc::new(AtomicU64::new(1));
        let preemption_condvar = Arc::new(Condvar::new());
        let preemption = Arc::new(Mutex::new(PreemptionState::new(
            clock,
            Arc::clone(&event_sequence),
        )));
        let executors = Arc::new(ExecutorDirectory::default());
        let queue = RunQueue::new(policy, event_sequence);
        let directory = Arc::downgrade(&executors);
        let _ = queue
            .inner
            .guest_idle_waker
            .set(GuestIdleWaker(Box::new(move |cpu| {
                if let Some(directory) = directory.upgrade() {
                    directory.wake_guest_idle(cpu);
                }
            })));
        Self {
            kernel,
            queue,
            executors,
            preemption,
            preemption_condvar,
            #[cfg(any(test, feature = "test-support"))]
            preemption_wait_observer: Mutex::new(None),
            snapshot_count: AtomicU64::new(0),
            generation_transition: Mutex::new(()),
            generation_observer: Mutex::new(None),
            discard_recorder: Mutex::new(None),
            executor_death: Mutex::new(ExecutorDeathVerdict::default()),
            #[cfg(test)]
            continuation_settlement_barriers: Mutex::new(None),
        }
    }

    pub fn policy(&self) -> &Arc<dyn SchedulingPolicy> {
        &self.queue.inner.policy
    }

    pub fn guest_cpus(&self) -> &[Arc<GuestCpu>] {
        &self.queue.inner.cpus
    }

    pub fn guest_cpu(&self, id: GuestCpuId) -> Option<Arc<GuestCpu>> {
        self.queue.inner.cpus.get(id.as_usize()).cloned()
    }

    pub fn install_discard_recorder(&self, recorder: Arc<dyn DiscardRecorder>) {
        *self.discard_recorder.lock() = Some(recorder);
    }

    /// Record an executor worker's death as the carrier's terminal verdict
    /// and tell every run wait. The first death is the verdict; a later one
    /// returns false and changes nothing. Executors are poked so none stays
    /// parked behind the verdict.
    pub fn publish_executor_death(&self, death: ExecutorDeath) -> bool {
        let observers = {
            let mut verdict = self.executor_death.lock();
            if verdict.death.is_some() {
                return false;
            }
            verdict.death = Some(death.clone());
            verdict.observers.clone()
        };
        self.poke_executor_control();
        for observer in observers {
            observer.executor_died(&death);
        }
        true
    }

    /// The carrier's executor death, if one happened.
    pub fn executor_death(&self) -> Option<ExecutorDeath> {
        self.executor_death.lock().death.clone()
    }

    /// Enrol a run wait on the executor-death verdict. One that is already
    /// recorded is delivered now, so a late wait never misses it.
    pub fn observe_executor_death(&self, observer: Arc<dyn ExecutorDeathObserver>) {
        let recorded = {
            let mut verdict = self.executor_death.lock();
            verdict.observers.push(Arc::clone(&observer));
            verdict.death.clone()
        };
        if let Some(death) = recorded {
            observer.executor_died(&death);
        }
    }

    /// Withdraw a run wait's enrolment once the wait has ended.
    pub fn forget_executor_death_observer(&self, observer: &Arc<dyn ExecutorDeathObserver>) {
        self.executor_death
            .lock()
            .observers
            .retain(|enrolled| !Arc::ptr_eq(enrolled, observer));
    }

    pub fn install_generation_observer(
        &self,
        observer: Arc<dyn SchedulerGenerationObserver>,
    ) -> Result<(), RunQueueError> {
        let mut slot = self.generation_observer.lock();
        if slot.is_some() {
            return Err(RunQueueError::ObserverAlreadyInstalled);
        }
        *slot = Some(observer);
        Ok(())
    }

    /// `target` is the exact thread object the caller already holds. It is
    /// passed in rather than looked up because the LOOKUP is what round 4 got
    /// wrong: a registry miss answers "is this key resolvable right now",
    /// which is not the same question as "will this generation ever run
    /// again", and the thread object carries the kernel graph's own answer.
    fn observe_generation_transition(
        &self,
        target: &Thread,
        thread: ThreadKey,
        predecessor: ExecutionGeneration,
        successor: ExecutionGeneration,
        kind: SchedulerGenerationTransition,
    ) -> GenerationTransitionOutcome {
        let observer = self.generation_observer.lock().clone();
        if let Some(observer) = observer
            && let Err(error) = observer.transition(thread, predecessor, successor, kind)
        {
            let kernel_view = self.kernel.scheduler_thread_execution_diagnostic(thread);
            let execution_state = target.execution_state();
            let liveness = self.kernel.scheduler_target_liveness(thread, target);
            return match classify_transition_rejection(liveness) {
                TransitionRejection::TargetReaped => {
                    // Captured live on 2026-09-07 under eight CPU hogs as
                    // `thread=ThreadKey { tid: LinuxTid(1864), serial:
                    // ThreadSerial(225511) } predecessor=84 successor=85
                    // kind=Runnable error=AuthorityMismatch kernel_view=thread
                    // absent from registry` — a carrier abort for a wake Linux
                    // would have discarded
                    // (`docs/conformance-campaigns/2026-09-04-ecosystem.md`).
                    tracing::debug!(?thread, ?predecessor, ?successor, ?kind, %error, %kernel_view, "scheduler transition target was reaped; publication rejected");
                    // Withholding the successor is only half of it. The
                    // observer put its predecessor record BACK when the
                    // rollover failed (correct for a live target), and for a
                    // reaped one nothing will ever take it out again: no
                    // successor is published, no executor runs that
                    // generation, and no exit or exec path names it. The
                    // `SubmissionAuthority` inside that record keeps
                    // a drain obligation alive, so the container's close
                    // never finishes. Liveness is this side's fact, so the
                    // retirement has to be ordered from here.
                    observer.retire_reaped(thread, predecessor);
                    GenerationTransitionOutcome::TargetReaped
                }
                TransitionRejection::LostExactTransition => {
                    // Round 4 called `std::process::abort()` here: a signal,
                    // no evidence, and — because the abort happened INSIDE the
                    // scheduler — no chance for the container's job wait to
                    // report anything at all. Lane B's sink turns it into a
                    // named `RuntimeError::KernelAborted` carrying a
                    // post-mortem of this exact graph, which the container job
                    // group picks up at its next poll. The settlement below
                    // still finishes, so the capture describes a settled
                    // graph rather than one frozen mid-transaction.
                    tracing::error!(?thread, ?predecessor, ?successor, ?kind, %error, ?execution_state, %kernel_view, "scheduler generation observer lost exact transition");
                    crate::kernel::debug::request_abort(
                        crate::kernel::debug::AbortReason::LostExactTransition {
                            tid: thread.tid.raw(),
                            serial: thread.serial.raw(),
                            predecessor: predecessor.raw(),
                            successor: successor.raw(),
                            transition: format!("{kind:?}"),
                            execution_state: format!("{execution_state:?}"),
                            kernel_view,
                        },
                    );
                    GenerationTransitionOutcome::LostExactTransition
                }
            };
        }
        if kind == SchedulerGenerationTransition::Terminal {
            let task_key = SchedThreadId::new(thread.serial.raw());
            let process_key = SchedProcessId::new(target.task_key().serial.raw());
            let sequence = self
                .queue
                .inner
                .event_sequence
                .fetch_add(1, Ordering::Relaxed);
            self.queue.inner.policy.on_event(&SchedulingEvent {
                sequence,
                thread: task_key,
                process: process_key,
                cpu: None,
                kind: SchedulingEventKind::Retire,
            });
        }
        GenerationTransitionOutcome::Recorded
    }

    /// Register an `M` and bind it to the next guest CPU round-robin.
    pub fn register_executor(
        &self,
        kick: Arc<dyn ExecutorKick>,
    ) -> Result<ExecutorRegistration, RunQueueError> {
        self.register_executor_bound(kick, None, false)
    }

    /// Register an `M`. A spare holds no `P` and parks until phase 3's
    /// `handoffp` gives it one; every other executor owns exactly one guest
    /// CPU for the carrier's life.
    pub fn register_executor_bound(
        &self,
        kick: Arc<dyn ExecutorKick>,
        bound_cpu: Option<GuestCpuId>,
        is_spare: bool,
    ) -> Result<ExecutorRegistration, RunQueueError> {
        let registration =
            self.executors
                .register(kick, bound_cpu, is_spare, self.queue.inner.cpus.len())?;
        if let Some(cpu) = registration.bound_cpu() {
            self.queue.inner.set_executor_online(cpu, true);
        }
        Ok(registration)
    }

    pub fn unregister_executor(
        &self,
        registration: &ExecutorRegistration,
    ) -> Result<(), RunQueueError> {
        let _transition = self.generation_transition.lock();
        self.executors.authenticate(registration)?;
        if registration.placement.lock().slot.is_some() {
            return Err(RunQueueError::ExecutorBusy);
        }
        self.queue.retire_executor(registration);
        let result = self.executors.unregister(registration);
        if result.is_ok()
            && let Some(cpu) = registration.bound_cpu()
        {
            self.queue.inner.set_executor_online(cpu, false);
            // Whatever is still queued on a CPU that just lost its `M` is
            // reachable only by stealing; nudge the others so it does not wait
            // for the next unrelated wake.
            self.queue.inner.nudge_all_cpus();
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn registered_executor_count(&self) -> usize {
        self.executors.state.lock().entries.len()
    }

    pub fn clear_executor_binding(
        &self,
        registration: &ExecutorRegistration,
    ) -> Result<(), RunQueueError> {
        self.executors.clear_binding(registration)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn admit_root(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<SubmissionAuthority, SchedulerError> {
        self.kernel
            .with_live_active_scheduler_thread(thread, generation, || {
                self.queue
                    .admit_root(&self.kernel, QueueKey { thread, generation })
            })
            .unwrap_or(Err(RunQueueError::AuthorityMismatch))
            .map_err(Into::into)
    }

    /// Reserve a first-generation submission before the thread is born.
    pub fn reserve_process_birth(
        &self,
        owner: &super::objects::TaskRef,
        thread: ThreadKey,
    ) -> Result<ProcessBirthSubmission, RunQueueError> {
        if owner.lifecycle() != super::objects::TaskLifecycle::Live {
            return Err(RunQueueError::SubmissionRejected);
        }
        let authority = self.queue.admit_root(
            &self.kernel,
            QueueKey {
                thread,
                generation: ExecutionGeneration::INITIAL,
            },
        )?;
        Ok(ProcessBirthSubmission {
            owner: owner.key(),
            authority,
        })
    }

    pub fn admit_process_root(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<SubmissionAuthority, SchedulerError> {
        self.kernel
            .with_live_scheduler_process_root(thread, generation, || {
                self.queue
                    .admit_root(&self.kernel, QueueKey { thread, generation })
            })
            .unwrap_or(Err(RunQueueError::AuthorityMismatch))
            .map_err(Into::into)
    }

    pub fn make_runnable(&self, thread: ThreadKey) -> Result<WakeDisposition, SchedulerError> {
        self.wake(thread)
    }

    /// Publish a brand-new thread's initial task state with its claimability
    /// gate already standing.
    ///
    /// The gate `admit_*` raises is not early enough on its own. A clone or
    /// fork child becomes `Runnable { INITIAL }` in the Kernel graph hundreds
    /// of lines before `prepare_submission` admits the submission that owns
    /// it -- the carrier backend, the COW token, the logical job and the start
    /// gate all come first -- and in that window the key is not marked, so a
    /// producer's wake (a futex on the tid the clone already copied out, a
    /// group signal) enqueued a CLAIMABLE row for a generation with no binding
    /// record at all. An executor claimed it, `resolve` reported "missing
    /// exact HVPatch task binding", the task settled `SnapshotRestoreFailed`
    /// and the carrier died -- `cpython-threading` `test_reinit_tls_after_fork`,
    /// reproduced in ~13 s at host load 9-15.
    ///
    /// Reserving the gate BEFORE the Kernel publication removes the window
    /// entirely: the key is unclaimable from the instant it can be woken until
    /// the submission that owns it publishes. The reservation is deliberately
    /// NOT the admission gate -- it belongs to the thread's first generation,
    /// not to any one authority, so it survives the `drop(dormant)` every
    /// clone-rollback arm performs. A failed publication takes its reservation
    /// with it, since nothing can ever be woken for a generation that does not
    /// exist.
    pub fn publish_initial_task_state_gated(
        &self,
        thread: &Arc<Thread>,
        state: super::objects::MigratableTaskState,
    ) -> Result<ExecutionGeneration, ThreadExecutionError> {
        let key = QueueKey {
            thread: thread.key(),
            generation: ExecutionGeneration::INITIAL,
        };
        self.queue.inner.reserve_prepublication(key);
        match thread.publish_initial_task_state(state) {
            Ok(generation) => {
                debug_assert_eq!(generation, ExecutionGeneration::INITIAL);
                Ok(generation)
            }
            Err(error) => {
                let mut shard = self.queue.inner.shard(key).lock();
                RunQueueInner::retire_gates(&mut shard, key);
                Err(error)
            }
        }
    }

    pub fn fail_runnable_exact(
        &self,
        key: ThreadKey,
        generation: ExecutionGeneration,
        reason: super::objects::ExecutionFailure,
    ) -> Result<(), SchedulerError> {
        let thread = self
            .kernel
            .exact_thread_for_scheduler(key)
            .ok_or(SchedulerError::UnknownThread)?;
        thread.fail_runnable_generation(generation, reason)?;
        self.queue.remove_exact(QueueKey {
            thread: key,
            generation,
        });
        if self.queue.len() == 0 {
            let mut preemption = self.preemption.lock();
            for res in preemption.residencies.values_mut() {
                if zone_queued_on_cpu(self.kernel(), res.cpu) == 0 {
                    res.reasons.remove(PreemptionReasons::FAIRNESS);
                }
            }
        }
        Ok(())
    }

    /// Cancel one exact dormant blocked generation without manufacturing a
    /// lease. The combined binding/authority observer is retired in the same
    /// serialized generation transaction before callers publish completion.
    pub fn fail_blocked_exact(
        &self,
        key: ThreadKey,
        generation: ExecutionGeneration,
        reason: super::objects::ExecutionFailure,
    ) -> Result<bool, SchedulerError> {
        let _transition = self.generation_transition.lock();
        let Some(thread) = self.kernel.exact_thread_for_scheduler(key) else {
            return Ok(false);
        };
        if !matches!(
            thread.execution_state(),
            super::objects::ThreadExecutionState::Blocked {
                generation: current,
                ..
            } if current == generation
        ) {
            return Ok(false);
        }
        let successor = match thread.fail_blocked_generation(generation, reason) {
            Ok(successor) => successor,
            Err(super::objects::ThreadExecutionError::InvalidTransition { .. }) => {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        // A terminal transition publishes nothing, so a reaped target changes
        // nothing here: the cancellation already happened in the Kernel.
        let _ = self.observe_generation_transition(
            &thread,
            key,
            generation,
            successor,
            SchedulerGenerationTransition::Terminal,
        );
        // Terminal retirement of the exact generation: a gate a dormant
        // admission or a pre-publication reservation left behind has nothing
        // to guard once the Kernel refuses to queue this generation again.
        self.queue.remove_exact(QueueKey {
            thread: key,
            generation,
        });
        Ok(true)
    }

    /// Serve one zone handback event for this scheduler: the single
    /// scheduler half of every carrier's handback publisher
    /// ([`crate::el1_zone::carrier_handback_publisher`], #4141). A moved
    /// native deadline is the carrier deadline driver's to serve, not the
    /// scheduler's.
    pub fn serve_handback_event(&self, event: crate::el1_zone::HandbackEvent<'_>) {
        use crate::el1_zone::HandbackEvent;
        match event {
            HandbackEvent::DeferredCaptured(records) => {
                let _ = self.kernel().auditors().zone_handbacks_captured(records);
            }
            HandbackEvent::Ready(record) => self.publish_zone_handback(record),
            HandbackEvent::NativeQueued => self.poke_executor_control(),
            HandbackEvent::ZoneDemandChanged => self.recompute_demand(),
            HandbackEvent::NativeDeadlineChanged => {}
        }
    }

    /// Hand a zone record the host now owns back to its thread: its zone
    /// wait becomes ready and the thread runnable (or, if it is still
    /// running and about to settle, kicked so it settles promptly).
    pub fn publish_zone_handback(&self, record: carrick_el1_abi::RecordRef) {
        if crate::el1_zone::route_native_handback(record) {
            return;
        }
        if crate::el1_zone::route_first_entry_handback(record) {
            return;
        }
        // A service record no vCPU slot would take: its thread's held row
        // goes to a host run queue instead, where any executor claims it.
        if let Some((thread, generation)) = crate::el1_zone::take_unplaced_service(record) {
            self.queue
                .inner
                .release_zone_row(QueueKey { thread, generation });
            // The row is now host-queued demand on its CPU: the thread
            // running there needs its fairness deadline, exactly as for an
            // ordinary enqueue (`after_insertion`).
            self.recompute_demand();
            return;
        }
        let Some(key) = crate::el1_zone::thread_key_of(record) else {
            return;
        };
        self.publish_zone_thread_handback(record, key);
    }

    fn publish_zone_thread_handback(&self, record: carrick_el1_abi::RecordRef, key: ThreadKey) {
        let Some(thread) = self.kernel.exact_thread_for_scheduler(key) else {
            return;
        };
        let Some(target) = thread.prepare_zone_handback(record) else {
            return;
        };
        // A delayed handback can outlive its task or continuation. The exact
        // target drops that retired notification without weakening auditors.
        let _ = self.wake_exact(target);
    }

    pub fn wake(&self, thread: ThreadKey) -> Result<WakeDisposition, SchedulerError> {
        let _transition = self.generation_transition.lock();
        let pending = match self.begin_wake(thread) {
            Ok(pending) => pending,
            Err(err) => {
                self.audit_wake_rejection(thread, &err);
                return Err(err);
            }
        };
        match self.commit_wake(pending) {
            Ok(disposition) => Ok(disposition),
            Err(err) => {
                self.audit_wake_rejection(thread, &err);
                Err(err)
            }
        }
    }

    /// Wake the exact target task and execution generation.
    ///
    /// Unlike untyped `wake`, `wake_exact` authenticates that the wake target
    /// belongs to the intended `TaskKey` and either the live generation or
    /// the registered continuation carried through later control quanta.
    /// Reaped tasks and retired generations return `Pending`.
    pub fn wake_exact(&self, target: ExactWakeTarget) -> Result<WakeDisposition, SchedulerError> {
        let _transition = self.generation_transition.lock();

        // 1. Check whether target task and thread are live in the kernel graph.
        let thread = {
            let state = self.kernel.registry().settled().read();
            let Some(record) = state.tasks.get(&target.task.id) else {
                tracing::debug!(
                    ?target,
                    "wake_exact of reaped/absent task dropped as pending"
                );
                return Ok(WakeDisposition::Pending);
            };
            if record.task.key() != target.task {
                tracing::debug!(?target, "wake_exact of recycled task dropped as pending");
                return Ok(WakeDisposition::Pending);
            }
            let Some(thread) = record.task.thread(target.thread.tid) else {
                tracing::debug!(?target, "wake_exact of retired thread dropped as pending");
                return Ok(WakeDisposition::Pending);
            };
            if thread.key() != target.thread {
                tracing::debug!(?target, "wake_exact of recycled thread dropped as pending");
                return Ok(WakeDisposition::Pending);
            }
            Arc::clone(&thread)
        };

        // 2. Thread is live in the kernel graph: admit wake.
        let admission = match self.queue.inner.try_admit_wake() {
            Ok(admission) => admission,
            Err(RunQueueError::Closed) => return Err(SchedulerError::Queue(RunQueueError::Closed)),
            Err(err) => return Err(SchedulerError::Queue(err)),
        };

        // 3. Authenticate the generation or still-owned continuation under
        // the thread lock. A retired owner is dropped cleanly as pending.
        let action = match thread.scheduler_wake_exact(
            target.thread,
            target.generation,
            target.continuation,
        ) {
            Ok(action) => action,
            Err(ThreadExecutionError::InvalidTransition { .. }) => {
                return Ok(WakeDisposition::Pending);
            }
            Err(err) => return Err(SchedulerError::Thread(err)),
        };

        let wake_action = self.translate_scheduler_action(&thread, action);

        self.commit_wake(PendingWake {
            action: wake_action,
            _admission: admission,
        })
    }

    /// Cancelled host waits need a control quantum even when their producer
    /// remains held. The continuation ID authenticates the operation before
    /// the existing control-wake owner changes scheduler state.
    pub(crate) fn wake_cancelled_continuation(
        &self,
        wake: crate::kernel::continuation::wait_service::CancelledContinuationWake,
    ) -> Result<WakeDisposition, SchedulerError> {
        let target = wake.target();
        let _transition = self.generation_transition.lock();
        let Some(id) = target.continuation else {
            return Ok(WakeDisposition::Pending);
        };
        let Some(thread) = self.kernel.exact_thread_for_scheduler(target.thread) else {
            return Ok(WakeDisposition::Pending);
        };
        if thread.task_key() != target.task
            || !thread.owns_cancelled_continuation(id, target.generation)
        {
            return Ok(WakeDisposition::Pending);
        }
        let admission = self.queue.inner.try_admit_wake()?;
        let action = thread.scheduler_control_wake(target.thread)?;
        let wake_action = self.translate_scheduler_action(&thread, action);
        self.commit_wake(PendingWake {
            action: wake_action,
            _admission: admission,
        })
    }

    /// Classify a rejected wake for the auditors.
    ///
    /// The verdict is read from the TYPED execution state and from exact key
    /// ownership in the graph, never from which list the target happened to
    /// be found in. The distinction that matters is `Exited` (the identity is
    /// still owned by the graph and simply cannot run -- an ordinary lost
    /// race) versus `Reaped` (nothing owns the identity any more -- the waker
    /// holds a stale authority). Reading list membership instead labelled a
    /// zombie `Reaped`, which is backwards: a zombie is exited-but-not-yet-
    /// waited-for, so its identity is still the parent's to consume.
    fn audit_wake_rejection(&self, thread: ThreadKey, err: &SchedulerError) {
        let state = self.kernel.registry().settled().read();
        let mut target = None;
        let mut reason = None;

        // A live task still owning the thread: its typed execution state is
        // the authority. A terminal state means an exit beat this wake.
        for record in state.tasks.values() {
            if let Some(t) = record.task.thread(thread.tid) {
                if t.key() == thread {
                    target = Some(record.task.key());
                    reason = Some(match t.execution_state() {
                        super::objects::ThreadExecutionState::Exited { .. }
                        | super::objects::ThreadExecutionState::Failed { .. } => {
                            crate::observe::WakeRejectionReason::Exited
                        }
                        _ => match err {
                            SchedulerError::Queue(RunQueueError::Closed) => {
                                crate::observe::WakeRejectionReason::Closed
                            }
                            SchedulerError::Queue(RunQueueError::AuthorityMismatch) => {
                                crate::observe::WakeRejectionReason::StaleGeneration
                            }
                            SchedulerError::Thread(
                                super::objects::ThreadExecutionError::SchedulerThreadMismatch {
                                    ..
                                },
                            ) => crate::observe::WakeRejectionReason::StaleGeneration,
                            _ => crate::observe::WakeRejectionReason::Other(err.to_string()),
                        },
                    });
                    break;
                }
            }
        }

        // The thread retired out of its task. Whether that is an exit or a
        // stale identity is a question about the TASK, answered by exact key:
        // a task id can be reallocated, so `contains_key` alone would call a
        // successor's liveness this thread's own.
        if target.is_none() {
            for retired in state.retired_threads.records().iter() {
                if retired._key == thread {
                    target = Some(retired._task);
                    let owned = state
                        .tasks
                        .get(&retired._task.id)
                        .is_some_and(|record| record.task.key() == retired._task)
                        || state
                            .retiring_tasks
                            .get(&retired._task.id)
                            .is_some_and(|record| record.task.key() == retired._task)
                        || state
                            .zombies
                            .get(&retired._task.id)
                            .is_some_and(|record| record.zombie.key == retired._task);
                    reason = Some(if owned {
                        crate::observe::WakeRejectionReason::Exited
                    } else {
                        crate::observe::WakeRejectionReason::Reaped
                    });
                    break;
                }
            }
        }

        // A zombie leader: exited, and its identity is still the parent's to
        // consume with `wait`. Delivering a wake to it is a no-op, not a use
        // of a reaped identity.
        if target.is_none() {
            for zombie_rec in state.zombies.values() {
                if super::ids::LinuxTid::for_task_leader(zombie_rec.zombie.key.id) == thread.tid {
                    target = Some(zombie_rec.zombie.key);
                    reason = Some(crate::observe::WakeRejectionReason::Exited);
                    break;
                }
            }
        }

        let Some(target) = target else {
            return;
        };
        let reason = reason.unwrap_or_else(|| match err {
            SchedulerError::UnknownThread => crate::observe::WakeRejectionReason::UnknownThread,
            SchedulerError::Queue(RunQueueError::Closed) => {
                crate::observe::WakeRejectionReason::Closed
            }
            SchedulerError::Queue(RunQueueError::AuthorityMismatch) => {
                crate::observe::WakeRejectionReason::StaleGeneration
            }
            SchedulerError::Thread(
                super::objects::ThreadExecutionError::SchedulerThreadMismatch { .. },
            ) => crate::observe::WakeRejectionReason::StaleGeneration,
            _ => crate::observe::WakeRejectionReason::Other(err.to_string()),
        });

        drop(state);
        self.kernel.auditors().wake_rejected(target, reason);
    }

    /// Schedule an owner-thread control quantum without completing the
    /// thread's guest-visible blocked continuation. This is intentionally a
    /// separate authority from `wake`: sleep, poll, and futex readiness may
    /// only be published by their real producers.
    pub fn wake_control(&self, thread: ThreadKey) -> Result<WakeDisposition, SchedulerError> {
        let _transition = self.generation_transition.lock();
        let admission = self.queue.inner.try_admit_wake()?;
        let action = self.decide_control_wake(thread)?;
        self.commit_wake(PendingWake {
            action,
            _admission: admission,
        })
    }

    fn begin_wake(&self, thread: ThreadKey) -> Result<PendingWake, SchedulerError> {
        let admission = self.queue.inner.try_admit_wake()?;
        let action = self.decide_wake(thread)?;
        Ok(PendingWake {
            action,
            _admission: admission,
        })
    }

    fn commit_wake(&self, pending: PendingWake) -> Result<WakeDisposition, SchedulerError> {
        let PendingWake { action, _admission } = pending;
        let result = match action {
            WakeAction::Queue { thread, key, .. } => {
                Ok(if self.enqueue_exact(thread, key, true)? {
                    WakeDisposition::Queued
                } else {
                    WakeDisposition::Coalesced
                })
            }
            action => self.deliver_wake(action),
        };
        drop(_admission);
        result
    }

    fn translate_scheduler_action(
        &self,
        thread: &Arc<Thread>,
        action: ThreadSchedulerAction,
    ) -> WakeAction {
        match action {
            ThreadSchedulerAction::Queue {
                key,
                predecessor,
                generation,
                closing_authorized,
            } => {
                if let Some(predecessor) = predecessor {
                    match self.observe_generation_transition(
                        thread,
                        key,
                        predecessor,
                        generation,
                        SchedulerGenerationTransition::Runnable,
                    ) {
                        GenerationTransitionOutcome::Recorded => {}
                        GenerationTransitionOutcome::TargetReaped => {
                            tracing::debug!(?key, "wake of a reaped task is a no-op");
                            return WakeAction::Pending;
                        }
                        GenerationTransitionOutcome::LostExactTransition => {
                            return WakeAction::Pending;
                        }
                    }
                }
                WakeAction::Queue {
                    thread: Arc::clone(thread),
                    key: QueueKey {
                        thread: key,
                        generation,
                    },
                    closing_authorized,
                }
            }
            ThreadSchedulerAction::Kick {
                executor,
                executor_epoch,
                key,
                generation,
            } => WakeAction::Kick(ExecutorKickToken {
                executor,
                executor_epoch,
                thread: key,
                generation,
            }),
            ThreadSchedulerAction::None => WakeAction::Pending,
        }
    }

    fn decide_wake(&self, key: ThreadKey) -> Result<WakeAction, SchedulerError> {
        let thread = self
            .kernel
            .exact_thread_for_scheduler(key)
            .ok_or(SchedulerError::UnknownThread)?;
        let action = thread.scheduler_wake(key)?;
        Ok(self.translate_scheduler_action(&thread, action))
    }

    fn decide_control_wake(&self, key: ThreadKey) -> Result<WakeAction, SchedulerError> {
        let thread = self
            .kernel
            .exact_thread_for_scheduler(key)
            .ok_or(SchedulerError::UnknownThread)?;
        let action = thread.scheduler_control_wake(key)?;
        Ok(self.translate_scheduler_action(&thread, action))
    }

    fn deliver_wake(&self, action: WakeAction) -> Result<WakeDisposition, SchedulerError> {
        match action {
            WakeAction::Queue {
                thread,
                key,
                closing_authorized,
                ..
            } => Ok(if self.enqueue_exact(thread, key, closing_authorized)? {
                WakeDisposition::Queued
            } else {
                WakeDisposition::Coalesced
            }),
            WakeAction::Kick(token) => {
                if self.executors.deliver(token) {
                    Ok(WakeDisposition::Kicked)
                } else {
                    Ok(WakeDisposition::Pending)
                }
            }
            WakeAction::Pending => Ok(WakeDisposition::Pending),
        }
    }

    fn enqueue_exact(
        &self,
        thread: Arc<Thread>,
        key: QueueKey,
        closing_authorized: bool,
    ) -> Result<bool, RunQueueError> {
        self.enqueue_exact_on(thread, key, closing_authorized, None)
    }

    fn enqueue_exact_on(
        &self,
        thread: Arc<Thread>,
        key: QueueKey,
        closing_authorized: bool,
        target_cpu: Option<GuestCpuId>,
    ) -> Result<bool, RunQueueError> {
        let outcome = self.queue.inner.enqueue(
            QueueRow {
                key,
                thread,
                closing_authorized,
            },
            closing_authorized,
            target_cpu,
        )?;
        self.after_insertion(outcome);
        Ok(outcome.queued())
    }

    /// Publish the exact row of a submission whose activation has just made
    /// its binding resolvable. Distinct from `enqueue_exact` because this is
    /// the transition that lifts the key's unpublished gate.
    fn publish_exact(&self, thread: Arc<Thread>, key: QueueKey) -> Result<bool, RunQueueError> {
        let outcome = self.queue.inner.publish(QueueRow {
            key,
            thread,
            closing_authorized: true,
        })?;
        self.after_insertion(outcome);
        Ok(outcome.queued())
    }

    /// Only a claimable row is work an executor can be sent looking for.
    fn after_insertion(&self, outcome: EnqueueOutcome) {
        if outcome == EnqueueOutcome::Claimable {
            let _ = self.executors.has_running();
            self.recompute_demand();
        }
    }

    pub fn preemption_condvar(&self) -> Arc<Condvar> {
        Arc::clone(&self.preemption_condvar)
    }

    pub fn live_deadline_count(&self) -> usize {
        self.preemption.lock().live_deadline_count()
    }

    pub fn has_deadline(&self, executor: ExecutorId) -> bool {
        self.preemption.lock().has_deadline(executor)
    }

    pub fn deadline_for(&self, executor: ExecutorId) -> Option<Instant> {
        self.preemption.lock().deadline_for(executor)
    }

    pub fn earliest_deadline(&self) -> Option<Instant> {
        self.preemption.lock().earliest_deadline()
    }

    pub fn poll_due_preemption_requests(
        &self,
    ) -> Vec<crate::kernel::scheduler::preemption::PreemptionRequest> {
        self.preemption.lock().poll_due_requests()
    }

    pub fn recompute_demand(&self) {
        recompute_demand_state(
            self.kernel(),
            &self.queue.inner,
            &self.preemption,
            &self.preemption_condvar,
        );
    }
}

fn zone_queued_on_cpu(kernel: &Kernel, cpu: GuestCpuId) -> usize {
    crate::el1_zone::zone_demand_on_cpu(kernel, cpu.as_u32())
}

pub(super) fn recompute_demand_state(
    kernel: &Kernel,
    queue: &RunQueueInner,
    preemption_lock: &Mutex<PreemptionState>,
    preemption_condvar: &Condvar,
) {
    if let Some(observation) = observe_demand(kernel, queue, preemption_lock) {
        apply_demand(observation, preemption_lock, preemption_condvar);
    }
}

/// One recompute's view of demand and its verdicts, applied later under the
/// preemption lock by [`apply_demand`] unless a newer observation has
/// already applied (#4142 review P0-4).
struct DemandObservation {
    seq: preemption::DemandObservationSeq,
    actions: Vec<(
        ExecutorId,
        preemption::DemandTicket,
        Option<PreemptionAction>,
    )>,
}

/// Observe the run queue's and the zone's demand and decide each running
/// residency's verdict, outside the preemption lock. The observation's
/// sequence is taken before any demand is read.
fn observe_demand(
    kernel: &Kernel,
    queue: &RunQueueInner,
    preemption_lock: &Mutex<PreemptionState>,
) -> Option<DemandObservation> {
    let (seq, candidates) = {
        let mut preemption = preemption_lock.lock();
        let seq = preemption.demand_observed.next();
        preemption.demand_observed = seq;
        let candidates = preemption
            .residencies
            .iter()
            .map(|(exec_id, res)| ResidencyCandidate {
                executor: *exec_id,
                ticket: res.ticket,
                cpu: res.cpu,
                start: res.start,
                thread: SchedThreadId::new(res.thread.serial.raw()),
                process: SchedProcessId::new(res.binding.thread.serial.raw()),
            })
            .collect::<Vec<_>>();
        (seq, candidates)
    };
    let demands = queue.snapshot_queued_demands();

    if candidates.is_empty() {
        return None;
    }

    // Sort candidates by residency start (oldest residency first)
    let mut sorted_candidates = candidates.clone();
    sorted_candidates.sort_by_key(|c| c.start);

    let mut matched_executors = std::collections::HashSet::new();
    let mut candidate_backlog: std::collections::HashMap<ExecutorId, usize> =
        std::collections::HashMap::new();

    for demand in &demands {
        if let Some(candidate) = sorted_candidates
            .iter()
            .find(|c| !matched_executors.contains(&c.executor) && demand.affinity.is_allowed(c.cpu))
        {
            matched_executors.insert(candidate.executor);
            *candidate_backlog.entry(candidate.executor).or_insert(0) += 1;
        } else if let Some(candidate) = sorted_candidates
            .iter()
            .find(|c| demand.affinity.is_allowed(c.cpu))
        {
            *candidate_backlog.entry(candidate.executor).or_insert(0) += 1;
        }
    }

    // A thread the guest schedules waits on its slot's zone queue and never
    // as a host row: the zone's own count is its demand on that CPU, for the
    // host-loaded thread an executor runs there (#4125).
    for candidate in &sorted_candidates {
        let queued = zone_queued_on_cpu(kernel, candidate.cpu);
        if queued > 0 {
            matched_executors.insert(candidate.executor);
            *candidate_backlog.entry(candidate.executor).or_insert(0) += queued;
        }
    }

    // Call policy.on_contention outside of locks
    let now = {
        let preemption = preemption_lock.lock();
        preemption.clock.now()
    };

    let mut actions = Vec::new();
    for candidate in &candidates {
        if matched_executors.contains(&candidate.executor) {
            let eligible_queued = *candidate_backlog.get(&candidate.executor).unwrap_or(&1);
            let elapsed = now.saturating_duration_since(candidate.start);
            let load = queue.cpu_load(candidate.cpu);
            let dispatch_ctx = DispatchContext {
                thread: candidate.thread,
                process: candidate.process,
                cpu: candidate.cpu,
                load,
            };
            let contention_ctx = ContentionContext {
                running: dispatch_ctx,
                residency_elapsed: elapsed,
                eligible_queued,
            };
            let action = queue.policy.on_contention(&contention_ctx);
            actions.push((candidate.executor, candidate.ticket, Some(action)));
        } else {
            actions.push((candidate.executor, candidate.ticket, None));
        }
    }
    Some(DemandObservation { seq, actions })
}

/// Apply one observation's verdicts under the preemption lock. A stale
/// observation (a newer one already applied) applies nothing, and a verdict
/// for a residency the executor no longer runs is skipped: neither may
/// cancel or arm a deadline a newer observation decided.
fn apply_demand(
    observation: DemandObservation,
    preemption_lock: &Mutex<PreemptionState>,
    preemption_condvar: &Condvar,
) {
    let mut preemption = preemption_lock.lock();
    if preemption.demand_applied > observation.seq {
        return;
    }
    preemption.demand_applied = observation.seq;
    let mut notify = false;
    let now = preemption.clock.now();

    for (executor, ticket, maybe_action) in observation.actions {
        if preemption
            .residencies
            .get(&executor)
            .is_none_or(|residency| residency.ticket != ticket)
        {
            continue;
        }
        match maybe_action {
            None => {
                // No demand for this executor: cancel unclaimed deadline
                if preemption.cancel_deadline(executor) {
                    notify = true;
                }
                if let Some(res) = preemption.residencies.get_mut(&executor) {
                    if !res.ticket_claimed {
                        res.reasons.remove(PreemptionReasons::FAIRNESS);
                    }
                }
            }
            Some(action) => {
                let res_info = preemption
                    .residencies
                    .get(&executor)
                    .map(|r| (r.start, r.budget.quantum(), r.ticket.0));
                if let Some((start, quantum, ticket)) = res_info {
                    let elapsed = now.saturating_duration_since(start);
                    match action {
                        PreemptionAction::KeepBudget => {
                            if elapsed >= quantum {
                                if let Some(res) = preemption.residencies.get_mut(&executor) {
                                    res.reasons.insert(PreemptionReasons::FAIRNESS);
                                }
                                let _ = preemption.cancel_deadline(executor);
                                notify = true;
                            } else {
                                let deadline = start + quantum;
                                if !preemption.has_deadline(executor) {
                                    preemption.schedule_deadline(
                                        executor,
                                        deadline,
                                        PreemptionReasons::FAIRNESS,
                                    );
                                    crate::event_ring::rec_sched_deadline(
                                        executor.raw(),
                                        quantum.as_millis() as u32,
                                        ticket,
                                    );
                                    notify = true;
                                }
                            }
                        }
                        PreemptionAction::ShortenTo(duration) => {
                            let effective = duration.min(quantum);
                            if elapsed >= effective {
                                if let Some(res) = preemption.residencies.get_mut(&executor) {
                                    res.reasons.insert(PreemptionReasons::FAIRNESS);
                                }
                                let _ = preemption.cancel_deadline(executor);
                                notify = true;
                            } else {
                                let deadline = start + effective;
                                let should_schedule = match preemption.deadline_for(executor) {
                                    Some(existing) => deadline < existing,
                                    None => true,
                                };
                                if should_schedule {
                                    preemption.schedule_deadline(
                                        executor,
                                        deadline,
                                        PreemptionReasons::FAIRNESS,
                                    );
                                    crate::event_ring::rec_sched_deadline(
                                        executor.raw(),
                                        effective.as_millis() as u32,
                                        ticket,
                                    );
                                    notify = true;
                                }
                            }
                        }
                        PreemptionAction::Preempt => {
                            if let Some(res) = preemption.residencies.get_mut(&executor) {
                                res.reasons.insert(PreemptionReasons::FAIRNESS);
                            }
                            let _ = preemption.cancel_deadline(executor);
                            notify = true;
                        }
                    }
                }
            }
        }
    }

    if notify {
        preemption_condvar.notify_all();
    }
}

impl Scheduler {
    pub fn take(&self, executor: &ExecutorRegistration) -> Result<RunnableThread, RunQueueError> {
        #[cfg(feature = "test-support")]
        tracing::trace!(
            target: "carrick::scheduler_take",
            cpu = u64::from(executor.bound_cpu().map_or(u32::MAX, GuestCpuId::as_u32)),
            "host scheduler take"
        );
        self.executors.authenticate(executor)?;
        let recorder = self.discard_recorder.lock().clone();
        let auditors = self.kernel.auditors();
        let claim = self
            .queue
            .take(executor, recorder.as_deref(), Some(&auditors))?;
        self.finish_take(executor, claim)
    }

    /// [`Self::take`] that returns `None` instead of parking: the executor
    /// waits in the guest's scheduler (EL1 plan 1d), where the wakes that
    /// would have ended a park reach it by `wake_from_guest_idle`.
    pub fn try_take(
        &self,
        executor: &ExecutorRegistration,
    ) -> Result<Option<RunnableThread>, RunQueueError> {
        #[cfg(feature = "test-support")]
        tracing::trace!(
            target: "carrick::scheduler_probe",
            cpu = u64::from(executor.bound_cpu().map_or(u32::MAX, GuestCpuId::as_u32)),
            "host scheduler probe"
        );
        self.executors.authenticate(executor)?;
        let recorder = self.discard_recorder.lock().clone();
        let auditors = self.kernel.auditors();
        match self
            .queue
            .try_take(executor, recorder.as_deref(), Some(&auditors))?
        {
            Some(claim) => self.finish_take(executor, claim).map(Some),
            None => Ok(None),
        }
    }

    /// Offer local host rows admitted before this queued guest service to
    /// the ordinary claim owner. The service remains queued when a host row
    /// wins, and a requeued compute successor cannot jump the waiting row.
    pub fn try_take_before_zone_service(
        &self,
        executor: &ExecutorRegistration,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Option<RunnableThread>, RunQueueError> {
        self.executors.authenticate(executor)?;
        let key = QueueKey { thread, generation };
        let before = self
            .queue
            .inner
            .shard(key)
            .lock()
            .zone_held
            .get(&key)
            .map(|row| row.order);
        let Some(before) = before else {
            return Ok(None);
        };
        let recorder = self.discard_recorder.lock().clone();
        let auditors = self.kernel.auditors();
        match self.queue.try_take_before(
            executor,
            recorder.as_deref(),
            Some(&auditors),
            Some(before),
        )? {
            Some(claim) => self.finish_take(executor, claim).map(Some),
            None => Ok(None),
        }
    }

    /// Claim the exact runnable generation `key` of a thread the guest
    /// schedules, for the executor whose vCPU EL1 runs it on (EL1 plan 1d).
    /// `None`: that generation is no longer runnable (it retired, or a
    /// racing wake coalesced it elsewhere).
    pub fn take_zone(
        &self,
        executor: &ExecutorRegistration,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Option<RunnableThread>, RunQueueError> {
        let key = QueueKey { thread, generation };
        self.executors.authenticate(executor)?;
        let recorder = self.discard_recorder.lock().clone();
        let auditors = self.kernel.auditors();
        match self
            .queue
            .take_zone(executor, key, recorder.as_deref(), Some(&auditors))
        {
            Some(claim) => self.finish_take(executor, claim).map(Some),
            None => Ok(None),
        }
    }

    /// The executor took zone thread `record` off its vCPU at an exit (the
    /// thread EL1 ran there exited to the host): make the thread runnable
    /// and claim it for this executor directly, with no queue and no other
    /// executor involved. `None`: a racing wake or retirement took it.
    pub fn adopt_zone_handback(
        &self,
        executor: &ExecutorRegistration,
        record: carrick_el1_abi::RecordRef,
    ) -> Result<Option<RunnableThread>, RunQueueError> {
        executor.leave_guest_idle(&self.queue.inner);
        if crate::el1_zone::route_native_handback(record) {
            return Ok(None);
        }
        let Some(key) = crate::el1_zone::thread_key_of(record) else {
            return Ok(None);
        };
        let Some(thread) = self.kernel.exact_thread_for_scheduler(key) else {
            return Ok(None);
        };
        self.queue.inner.begin_zone_adoption(key);
        // A stale record (the thread has moved on, e.g. to a host wait) has
        // no handback to prepare, but a racing wake of the thread may still
        // publish its row inside this window: that row was handed here and
        // is claimed below, never left held with no service record.
        if let Some(target) = thread.prepare_zone_handback(record) {
            let _ = self.wake_exact(target);
        }
        let Some(handed) = self.queue.inner.finish_zone_adoption(key) else {
            // No row was published in the window (the wake coalesced or was
            // refused): someone else owns this thread's next run.
            return Ok(None);
        };
        self.take_zone(executor, handed.thread, handed.generation)
    }

    fn finish_take(
        &self,
        executor: &ExecutorRegistration,
        claim: QueueClaim,
    ) -> Result<RunnableThread, RunQueueError> {
        let QueueClaim {
            row,
            lease,
            obligation,
        } = claim;
        let binding = ExecutorBinding {
            executor: executor.id,
            executor_epoch: lease.executor_epoch(),
            thread: row.key.thread,
            generation: row.key.generation,
        };
        if let Err(error) = self.executors.bind(executor, binding) {
            drop(lease);
            return Err(error);
        }
        // A spare running on a lent CPU whose owner became ready to return
        // before this binding existed was not kickable then: kick it now, so
        // the quantum it starts ends at once and the CPU goes back (the owner
        // marks itself ready, then kicks a bound borrower; this binds, then
        // looks for a ready owner, so one of the two sees the other).
        if self.queue.inner.lent_cpu_wanted_back(executor.id) {
            self.executors.deliver_kick_to(executor.id);
        }
        let bound_cpu = executor.bound_cpu().unwrap_or(GuestCpuId::new(0));
        if let Err(error) = row.thread.publish_affinity_residency(
            binding,
            bound_cpu,
            Arc::downgrade(&executor.kick),
        ) {
            // No guest entry may own an unpublished residency. Retire the
            // exact binding and lease through the existing failed-claim path.
            self.executors.unbind(binding);
            drop(lease);
            self.queue.inner.finish_claim();
            return Err(match error {
                ThreadExecutionError::GenerationExhausted => {
                    RunQueueError::AffinityResidencyExhausted
                }
                _ => RunQueueError::AuthorityMismatch,
            });
        }
        row.thread.set_last_cpu(bound_cpu);
        let thread_id = SchedThreadId::new(row.thread.key().serial.raw());
        let process_id = SchedProcessId::new(row.thread.task_key().serial.raw());
        let load = self.queue.load_of(bound_cpu);
        let dispatch_ctx = DispatchContext {
            thread: thread_id,
            process: process_id,
            cpu: bound_cpu,
            load,
        };
        let budget = self.queue.inner.policy.on_dispatch(&dispatch_ctx);
        let (_ticket, sequence) = self.preemption.lock().register_residency(
            binding,
            bound_cpu,
            budget,
            row.thread.key(),
            row.key.generation,
            preemption::ConsumedRunTime::NONE,
        );
        crate::event_ring::rec_sched_dispatch(
            row.thread.key().serial.raw() as i32,
            executor.id.raw(),
            bound_cpu.as_usize(),
        );
        crate::event_ring::rec_sched_budget(
            executor.id.raw(),
            budget.quantum().as_millis() as u32,
            row.key.generation.raw(),
        );
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: thread_id,
            process: process_id,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Dispatch,
        });
        self.recompute_demand();
        Ok(RunnableThread {
            thread: row.thread,
            key: row.key,
            binding,
            lease: Some(lease),
            queue: Arc::downgrade(&self.queue.inner),
            claim: Some(obligation),
            guest_cpu: bound_cpu,
        })
    }

    /// Give the CPU `executor` borrowed back to its host-waiting owner if
    /// that owner is ready to return (EL1 plan 1d: an executor claims zone
    /// work before it would reach the run queue's own check). True if it
    /// did: `executor` holds no CPU now.
    pub fn release_lent_cpu_if_returning(&self, executor: &ExecutorRegistration) -> bool {
        self.queue.inner.release_handoff(executor.id, true)
    }

    pub fn poke_executor_control(&self) {
        self.queue.inner.poke_control();
    }

    pub fn request_residency_flush(&self, executor: ExecutorId) {
        // Placement transitions and spare parking share the lifecycle lock.
        // Publish the request before releasing it: a spare cannot bind after
        // a None snapshot and then sleep on a CPU we did not select to nudge.
        let bound_cpu = {
            let _lifecycle = self.queue.inner.state.lock();
            let (bound_cpu, flush_requested) = {
                let state = self.executors.state.lock();
                match state.entries.get(&executor) {
                    Some(entry) => (
                        entry.placement.lock().cpu,
                        Arc::clone(&entry.flush_requested),
                    ),
                    None => return,
                }
            };
            #[cfg(test)]
            if let Some((arrived, resume)) = self.queue.inner.flush_publication_gate.lock().take() {
                arrived.wait();
                resume.wait();
            }
            flush_requested.store(ResidencyFlushRequest::Requested, Ordering::Release);
            self.queue.inner.changed.notify_all();
            bound_cpu
        };
        // CPU locks and backend callbacks must remain outside lifecycle.
        self.executors.wake_guest_idle_executor(executor);
        if let Some(cpu) = bound_cpu
            && let Some(guest_cpu) = self.queue.inner.cpus.get(cpu.as_usize())
        {
            guest_cpu.nudge();
        }
    }

    pub fn settle_blocked(
        &self,
        mut running: RunnableThread,
        reason: BlockedReason,
    ) -> Result<SettlementDisposition, SchedulerError> {
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        let lease = running.take_lease();
        let action = running
            .thread
            .scheduler_park_from_executor(lease, reason)
            .map_err(|(error, _lease)| error)?;
        let successor = running
            .thread
            .execution_state()
            .generation()
            .ok_or(RunQueueError::AuthorityMismatch)?;
        let kind = if matches!(
            running.thread.execution_state(),
            super::objects::ThreadExecutionState::Blocked { .. }
        ) {
            SchedulerGenerationTransition::Blocked
        } else {
            SchedulerGenerationTransition::Runnable
        };
        // A reaped target does NOT abandon this transaction. Returning early
        // here left the executor bound, the claim unfinished and the lease
        // already taken, and the pool then failed the terminal ASID retirement
        // and dropped a published MM authority — the `conf-60360-c00` /
        // `conf-76099-c00` carrier FATAL. Settle exactly as usual; only the
        // successor publication below is withheld.
        let observed = self.observe_generation_transition(
            &running.thread,
            running.thread_key(),
            predecessor,
            successor,
            kind,
        );
        self.executors.unbind(running.binding);
        self.queue
            .inner
            .release_handoff(running.binding.executor, false);
        let bound_cpu = running.guest_cpu();
        let task_key = SchedThreadId::new(running.thread.key().serial.raw());
        let process_key = SchedProcessId::new(running.thread.task_key().serial.raw());
        self.preemption
            .lock()
            .finalize_residency(running.binding.executor);
        let stop_reason = match reason {
            BlockedReason::HostWait => SchedulingStopReason::HostWait,
            _ => SchedulingStopReason::Blocked,
        };
        let sequence = self
            .queue
            .inner
            .event_sequence
            .fetch_add(1, Ordering::Relaxed);
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task_key,
            process: process_key,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Stop(stop_reason),
        });
        self.recompute_demand();
        drop(_transition);
        if observed == GenerationTransitionOutcome::Recorded {
            self.apply_settlement_action(
                Some(running.binding.executor),
                &running.thread,
                action,
                None,
            )?;
        }
        running.finish_claim();
        Ok(SettlementDisposition::from_outcome(observed))
    }

    pub fn settle_blocked_continuation(
        &self,
        running: RunnableThread,
        continuation: crate::kernel::continuation::BlockedContinuation,
        registration: crate::kernel::continuation::ContinuationRegistration,
    ) -> Result<SettlementDisposition, SchedulerError> {
        self.settle_blocked_continuation_then(running, continuation, registration, |_enrolled| {
            Ok::<(), core::convert::Infallible>(())
        })
        .map_err(|error| match error {
            BlockedHandoffError::Scheduler(error) => error,
            BlockedHandoffError::AfterEnrol(never) => match never {},
        })
    }

    /// Park `running` on `continuation`, enrol its registration after the
    /// seat is released, and only then run `after_enrol`.
    ///
    /// `after_enrol` is the deferred publication step of a parked operation
    /// whose wake source does not exist until it runs (a vfork child's
    /// activation). It runs only against the registration owner's
    /// [`EnrolledHandoff`](crate::kernel::continuation::EnrolledHandoff)
    /// proof: never when enrolment fails, when the registration was
    /// cancelled inside the handoff window, or when the target was reaped.
    /// Dropping its captured state is the rollback. When it fails after a
    /// successful enrolment the parked thread is failed exactly once at its
    /// successor generation, which also cancels its wait registration.
    ///
    /// The settlement keeps one drain obligation from its claim's release
    /// until its successor is published or exactly retired, so a closing
    /// queue cannot finish while a latched wake's successor has no row.
    pub fn settle_blocked_continuation_then<E>(
        &self,
        mut running: RunnableThread,
        mut continuation: crate::kernel::continuation::BlockedContinuation,
        registration: crate::kernel::continuation::ContinuationRegistration,
        after_enrol: impl FnOnce(crate::kernel::continuation::EnrolledHandoff) -> Result<(), E>,
    ) -> Result<SettlementDisposition, BlockedHandoffError<E>> {
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        if continuation.authority().thread() != running.thread_key()
            || continuation.authority().execution_generation() != running.generation()
        {
            return Err(SchedulerError::from(RunQueueError::AuthorityMismatch).into());
        }
        let enrol_handoff = continuation
            .attach_registration_for_handoff(registration)
            .map_err(|_| SchedulerError::from(RunQueueError::AuthorityMismatch))?;
        let lease = running.take_lease();
        let action = running
            .thread
            .scheduler_park_continuation_from_executor(lease, BlockedReason::HostWait, continuation)
            .map_err(|(error, _lease)| SchedulerError::from(error))?;
        let successor = running
            .thread
            .execution_state()
            .generation()
            .ok_or(SchedulerError::from(RunQueueError::AuthorityMismatch))?;
        let kind = if matches!(
            running.thread.execution_state(),
            super::objects::ThreadExecutionState::Blocked { .. }
        ) {
            SchedulerGenerationTransition::Blocked
        } else {
            SchedulerGenerationTransition::Runnable
        };
        // A reaped target does NOT abandon this transaction. Returning early
        // here left the executor bound, the claim unfinished and the lease
        // already taken, and the pool then failed the terminal ASID retirement
        // and dropped a published MM authority — the `conf-60360-c00` /
        // `conf-76099-c00` carrier FATAL. Settle exactly as usual; only the
        // successor publication below is withheld.
        let observed = self.observe_generation_transition(
            &running.thread,
            running.thread_key(),
            predecessor,
            successor,
            kind,
        );
        self.executors.unbind(running.binding);
        self.queue
            .inner
            .release_handoff(running.binding.executor, false);
        let bound_cpu = running.guest_cpu();
        let task_key = SchedThreadId::new(running.thread.key().serial.raw());
        let process_key = SchedProcessId::new(running.thread.task_key().serial.raw());
        self.preemption
            .lock()
            .finalize_residency(running.binding.executor);
        let sequence = self
            .queue
            .inner
            .event_sequence
            .fetch_add(1, Ordering::Relaxed);
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task_key,
            process: process_key,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Stop(SchedulingStopReason::HostWait),
        });
        self.recompute_demand();
        drop(_transition);
        #[cfg(test)]
        if let Some((at_clear, release)) = self.continuation_settlement_barriers.lock().clone() {
            at_clear.wait();
            release.wait();
        }
        // The claim was this settlement's drain obligation, and a latched
        // wake may already have made the successor Runnable: keep one
        // obligation from here until that successor is published or exactly
        // retired, so a closing queue cannot finish in between. The seat
        // itself is released now, before enrolment.
        let settlement_drain = DrainObligation::retain(&self.queue.inner, DrainPhase::Settlement);
        running.finish_claim();
        let reason = super::objects::ExecutionFailure::SnapshotRestoreFailed;
        // Only a successful enrolment admits the deferred step. A reaped
        // target has no enrolment, and a registration cancelled inside the
        // handoff window is already terminal: in both, `after_enrol` is
        // dropped unrun, and its captured state is the only rollback the
        // deferred step needs.
        if observed == GenerationTransitionOutcome::Recorded {
            use crate::kernel::continuation::HandoffEnrolment;
            let failure = match enrol_handoff.enrol() {
                Ok(HandoffEnrolment::Enrolled(enrolled)) => after_enrol(enrolled)
                    .err()
                    .map(BlockedHandoffError::AfterEnrol),
                Ok(HandoffEnrolment::AlreadyTerminal) => {
                    drop(after_enrol);
                    None
                }
                Err(_) => Some(SchedulerError::from(RunQueueError::AuthorityMismatch).into()),
            };
            if let Some(error) = failure {
                if !self.fail_blocked_exact(running.thread_key(), successor, reason)? {
                    self.fail_runnable_exact(running.thread_key(), successor, reason)?;
                }
                return Err(error);
            }
            if matches!(action, ThreadSchedulerAction::None) {
                // A control-only wake that raced enrolment did not publish
                // an event. Replay its latched quantum under the transition
                // lock only if this exact successor is still blocked.
                let _transition = self.generation_transition.lock();
                if matches!(running.thread.execution_state(),
                    super::objects::ThreadExecutionState::Blocked { generation, .. } if generation == successor)
                    && running
                        .thread
                        .scheduler_control_quantum(running.thread_key())
                        .map_err(SchedulerError::from)?
                        .is_some()
                {
                    let wake = running
                        .thread
                        .scheduler_control_wake(running.thread_key())
                        .map_err(SchedulerError::from)?;
                    self.deliver_wake(self.translate_scheduler_action(&running.thread, wake))?;
                }
            } else {
                self.apply_settlement_action(
                    Some(running.binding.executor),
                    &running.thread,
                    action,
                    None,
                )?;
            }
        }
        drop(settlement_drain);
        Ok(SettlementDisposition::from_outcome(observed))
    }

    pub fn begin_switch_out(&self, running: &RunnableThread) -> Result<(), SchedulerError> {
        running.thread.begin_switch_out(running.lease())?;
        Ok(())
    }

    pub fn restore_saved_lease(
        &self,
        running: &mut RunnableThread,
        lease: ThreadExecutionLease,
    ) -> Result<(), (SchedulerError, ThreadExecutionLease)> {
        running
            .restore_lease(lease)
            .map_err(|(error, lease)| (error.into(), lease))
    }

    /// Transfer the current non-cloneable worker claim to an already-published
    /// exec replacement. The caller's publication closure swaps the combined
    /// binding/submission-authority record while this generation mutex is
    /// held; only then does the exact kick token become the successor.
    pub fn retarget_running_exec<T>(
        &self,
        running: &mut RunnableThread,
        committed: super::exec::CommittedExecTransition,
        lease: ThreadExecutionLease,
        publish: impl FnOnce(&super::exec::CommittedExecSchedulerParts) -> Result<T, TrapError>,
    ) -> Result<T, SchedulerRetargetError> {
        let generation_transition = self.generation_transition.lock();
        let committed = committed.into_scheduler_parts()?;
        let replacement = Arc::clone(committed.context.thread());
        let lease_identity = lease.task_state_authority()?;
        if running.lease.is_some()
            || lease.executor() != running.binding.executor
            || lease.thread_key() != replacement.key()
            || running.thread_key() != committed.predecessor_thread
            || running.thread.task_key() != committed.task
            || replacement.task_key() != committed.task
            || replacement.key() != committed.successor_thread
            || committed.context.shared().mm().id() != committed.successor_mm
            || committed.predecessor_mm == committed.successor_mm
            || lease_identity != (committed.successor_mm, committed.successor_asid_generation)
        {
            return Err(RunQueueError::AuthorityMismatch.into());
        }
        replacement.validate_running_execution_lease(&lease)?;
        let successor = ExecutorBinding {
            executor: lease.executor(),
            executor_epoch: lease.executor_epoch(),
            thread: replacement.key(),
            generation: lease.generation(),
        };
        let mut published = None;
        let mut publication_error = None;
        let mut publish = Some(publish);
        let mut publish_once = || match publish.take().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::scheduler_exec_retarget",
                "publish closure missing in retarget_running_exec"
            );
        })(&committed)
        {
            Ok(value) => {
                published = Some(value);
                true
            }
            Err(error) => {
                publication_error = Some(error);
                false
            }
        };
        if !self
            .executors
            .rebind_exact_with(running.binding, successor, &mut publish_once)
        {
            if let Some(error) = publication_error {
                return Err(SchedulerRetargetError::Publication(error));
            }
            // The Kernel replacement and combined record are already visible;
            // continuing without the matching kick token would split worker
            // authority. There is no safe predecessor rollback here.
            carrick_fatal!(
                "kernel::scheduler_exec_retarget",
                "rebind_exact_with failed in retarget_running_exec"
            );
        }
        let published = published.unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::scheduler_exec_retarget",
                "missing published receipt in retarget_running_exec"
            );
        });
        running.thread = replacement;
        running.key = QueueKey {
            thread: successor.thread,
            generation: successor.generation,
        };
        running.binding = successor;
        running.lease = Some(lease);
        if let Some(kick) = self.executors.kick_of(successor.executor()) {
            running.thread.publish_affinity_residency(
                successor,
                running.guest_cpu,
                Arc::downgrade(&kick),
            )?;
        }
        drop(generation_transition);
        self.kernel
            .release_vfork_after_exec_publication(committed.publication_receipt)?;
        Ok(published)
    }

    pub fn settle_failed(
        &self,
        mut running: RunnableThread,
        reason: super::objects::ExecutionFailure,
    ) -> Result<(), SchedulerError> {
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        let failure = if let Some(lease) = running.lease.take() {
            running
                .thread
                .fail_from_executor(lease, reason)
                .map(|()| {
                    running
                        .thread
                        .execution_state()
                        .generation()
                        .unwrap_or_else(|| {
                            carrick_fatal!(
                                "kernel::thread_settlement",
                                "missing generation in settle_failed"
                            );
                        })
                })
                .map_err(|(error, lease)| (error, Some(lease)))
        } else {
            running
                .thread
                .fail_claimed_execution(
                    predecessor,
                    running.binding.executor,
                    running.binding.executor_epoch,
                    reason,
                )
                .map_err(|error| (error, None))
        };
        match failure {
            Ok(successor) => {
                // Terminal: nothing is published either way, and a reaped
                // target must not abandon the retirement transaction.
                let _ = self.observe_generation_transition(
                    &running.thread,
                    running.thread_key(),
                    predecessor,
                    successor,
                    SchedulerGenerationTransition::Terminal,
                );
                self.executors.unbind(running.binding);
                self.queue
                    .inner
                    .release_handoff(running.binding.executor, false);
                let _bound_cpu = running.guest_cpu();
                self.preemption
                    .lock()
                    .finalize_residency(running.binding.executor);
                drop(_transition);
                running.finish_claim();
                Ok(())
            }
            Err((error, lease)) => {
                if let Some(lease) = lease
                    && let Err((_restore_error, lease)) = running.restore_lease(lease)
                {
                    drop(lease);
                }
                Err(error.into())
            }
        }
    }

    pub fn settle_runnable(&self, running: RunnableThread) -> Result<(), SchedulerError> {
        self.settle_runnable_successor(running).map(|_| ())
    }

    pub fn settle_runnable_successor(
        &self,
        mut running: RunnableThread,
    ) -> Result<SettlementDisposition, SchedulerError> {
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        let lease = running.take_lease();
        let action = running
            .thread
            .scheduler_yield_from_executor(lease)
            .map_err(|(error, _lease)| error)?;
        let native_blocked = match running.thread.execution_state() {
            super::objects::ThreadExecutionState::Blocked { generation, .. } => Some(generation),
            _ => None,
        };
        let successor = native_blocked.or_else(|| match action {
            ThreadSchedulerAction::Queue {
                key, generation, ..
            } if key == running.key.thread => Some(generation),
            ThreadSchedulerAction::Queue { .. }
            | ThreadSchedulerAction::Kick { .. }
            | ThreadSchedulerAction::None => None,
        });
        // A yield whose target was reaped in flight still settles: the same
        // early return that abandoned `settle_blocked` abandoned this one, and
        // an abandoned yield is what the executor loop reported as "executor
        // worker died error=exact thread generation is not live" before the
        // pool cascaded into a carrier FATAL.
        let observed = match successor {
            Some(successor) => self.observe_generation_transition(
                &running.thread,
                running.thread_key(),
                predecessor,
                successor,
                if native_blocked.is_some() {
                    SchedulerGenerationTransition::Blocked
                } else {
                    SchedulerGenerationTransition::Runnable
                },
            ),
            None => GenerationTransitionOutcome::Recorded,
        };
        self.executors.unbind(running.binding);
        self.queue
            .inner
            .release_handoff(running.binding.executor, false);
        let bound_cpu = running.guest_cpu();
        let finalized = self
            .preemption
            .lock()
            .finalize_residency(running.binding.executor);
        let stop_reason = if native_blocked.is_some() {
            SchedulingStopReason::HostWait
        } else {
            match finalized {
                Some(res) if !res.reasons.is_empty() => SchedulingStopReason::Preempted,
                _ => SchedulingStopReason::Yielded,
            }
        };
        let sequence = self
            .queue
            .inner
            .event_sequence
            .fetch_add(1, Ordering::Relaxed);
        let task_key = SchedThreadId::new(running.thread.key().serial.raw());
        let process_key = SchedProcessId::new(running.thread.task_key().serial.raw());
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task_key,
            process: process_key,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Stop(stop_reason),
        });
        self.recompute_demand();
        drop(_transition);
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
        let target_cpu = running.thread.last_cpu();
        if observed == GenerationTransitionOutcome::Recorded {
            self.apply_settlement_action(
                Some(running.binding.executor),
                &running.thread,
                action,
                target_cpu,
            )?;
        }
        running.finish_claim();
        // A reaped target has no reachable successor to report. Its process
        // job's terminal result is published by the CALLER, which owns the
        // job; reporting the disposition is how it learns it must.
        let _ = successor;
        Ok(SettlementDisposition::from_outcome(observed))
    }

    pub fn settle_exited(&self, mut running: RunnableThread) -> Result<(), SchedulerError> {
        let settle_tid = running.thread_key().tid.raw();
        let settle_generation = running.generation().raw();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 1);
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        let lease = running.take_lease();
        running
            .thread
            .exit_from_executor(lease)
            .map_err(|(error, _lease)| error)?;
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 2);
        let successor = running
            .thread
            .execution_state()
            .generation()
            .ok_or(RunQueueError::AuthorityMismatch)?;
        // Terminal: nothing is published either way, and a reaped target must
        // not abandon the exit transaction.
        let _ = self.observe_generation_transition(
            &running.thread,
            running.thread_key(),
            predecessor,
            successor,
            SchedulerGenerationTransition::Terminal,
        );
        self.executors.unbind(running.binding);
        self.queue
            .inner
            .release_handoff(running.binding.executor, false);
        let bound_cpu = running.guest_cpu();
        let task_key = SchedThreadId::new(running.thread.key().serial.raw());
        let process_key = SchedProcessId::new(running.thread.task_key().serial.raw());
        self.preemption
            .lock()
            .finalize_residency(running.binding.executor);
        let sequence = self
            .queue
            .inner
            .event_sequence
            .fetch_add(1, Ordering::Relaxed);
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task_key,
            process: process_key,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Stop(SchedulingStopReason::Exited),
        });
        self.recompute_demand();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 3);
        drop(_transition);
        running.finish_claim();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 4);
        Ok(())
    }

    pub fn settle_exec_consumed_exited(
        &self,
        mut running: RunnableThread,
        consumed: super::objects::ExecConsumedPredecessorAuthority,
    ) -> Result<(), SchedulerError> {
        if consumed.thread_key() != running.thread_key()
            || consumed.generation() != running.generation()
            || consumed.executor() != running.binding.executor
            || consumed.executor_epoch() != running.binding.executor_epoch
        {
            return Err(RunQueueError::AuthorityMismatch.into());
        }
        let settle_tid = running.thread_key().tid.raw();
        let settle_generation = running.generation().raw();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 1);
        let _transition = self.generation_transition.lock();
        let predecessor = running.generation();
        let state = running.thread.execution_state();
        let successor = match state {
            super::objects::ThreadExecutionState::Exited { generation }
                if predecessor.next() == Some(generation) =>
            {
                generation
            }
            _ => return Err(RunQueueError::AuthorityMismatch.into()),
        };
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 2);
        let _ = self.observe_generation_transition(
            &running.thread,
            running.thread_key(),
            predecessor,
            successor,
            SchedulerGenerationTransition::Terminal,
        );
        self.executors.unbind(running.binding);
        self.queue
            .inner
            .release_handoff(running.binding.executor, false);
        let bound_cpu = running.guest_cpu();
        let task_key = SchedThreadId::new(running.thread.key().serial.raw());
        let process_key = SchedProcessId::new(running.thread.task_key().serial.raw());
        self.preemption
            .lock()
            .finalize_residency(running.binding.executor);
        let sequence = self
            .queue
            .inner
            .event_sequence
            .fetch_add(1, Ordering::Relaxed);
        self.queue.inner.policy.on_event(&SchedulingEvent {
            sequence,
            thread: task_key,
            process: process_key,
            cpu: Some(bound_cpu),
            kind: SchedulingEventKind::Stop(SchedulingStopReason::Exec),
        });
        self.recompute_demand();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 3);
        drop(_transition);
        running.finish_claim();
        crate::event_ring::rec_hvpatch_settle_step(settle_tid, settle_generation, 4);
        Ok(())
    }

    fn apply_settlement_action(
        &self,
        executor: Option<ExecutorId>,
        thread: &Arc<Thread>,
        action: ThreadSchedulerAction,
        target_cpu: Option<GuestCpuId>,
    ) -> Result<(), SchedulerError> {
        match action {
            ThreadSchedulerAction::Queue {
                key,
                predecessor: _,
                generation,
                closing_authorized,
            } => {
                if let Err(error) = self.enqueue_exact_on(
                    Arc::clone(thread),
                    QueueKey {
                        thread: key,
                        generation,
                    },
                    closing_authorized,
                    target_cpu,
                ) {
                    if let Some(recorder) = self.discard_recorder.lock().as_ref() {
                        let exec_id = executor.unwrap_or_else(|| ExecutorId::from_scheduler(1));
                        recorder.record_discard(
                            exec_id,
                            key,
                            generation,
                            thread.execution_diagnostic(),
                            format!("enqueue_error: {error}"),
                        );
                    }
                    return Err(error.into());
                }
            }
            ThreadSchedulerAction::Kick { .. } | ThreadSchedulerAction::None => {}
        }
        Ok(())
    }

    pub fn kernel(&self) -> &Arc<Kernel> {
        &self.kernel
    }

    /// What the kernel-debug endpoint and the abort sink read about the run
    /// queue, produced WITHOUT ever blocking on a run-queue lock.
    ///
    /// The lifecycle is taken from the atomic `RunQueueInner` publishes it to,
    /// the totals are atomics already, and the parked-executor census is a
    /// `try_lock` that reports [`WaiterCensus::RunQueueLocked`] rather than
    /// waiting. This reader has to be able to speak in exactly the state it
    /// exists to describe.
    pub fn scheduler_summary(&self) -> SchedulerSummary {
        let lifecycle = match self.queue.inner.lifecycle() {
            QueueLifecycle::Open => "open",
            QueueLifecycle::Closing => "closing",
            QueueLifecycle::Closed => "closed",
        }
        .to_owned();
        let residencies = self.preemption.try_lock().map(|preemption| {
            let now = preemption.clock.now();
            preemption
                .residencies
                .values()
                .map(|res| {
                    let deadline_remaining_ns =
                        preemption.deadline_for(res.binding.executor()).map(|dl| {
                            if dl > now {
                                u64::try_from(dl.duration_since(now).as_nanos()).unwrap_or(u64::MAX)
                            } else {
                                0
                            }
                        });
                    crate::kernel::debug::dto::DebugResidencyRow {
                        executor: res.binding.executor().raw(),
                        thread: crate::kernel::debug::dto::thread_key(res.thread),
                        generation: res.generation.raw(),
                        cpu: res.cpu.as_usize(),
                        ticket: res.ticket.0,
                        budget_ns: u64::try_from(res.budget.quantum().as_nanos())
                            .unwrap_or(u64::MAX),
                        reasons: res.reasons.bits(),
                        deadline_remaining_ns,
                        ticket_claimed: res.ticket_claimed,
                    }
                })
                .collect()
        });
        SchedulerSummary {
            host_wait: self.host_wait_census(),
            lifecycle,
            queued_len: self.queue.inner.total_queued.load(Ordering::Acquire),
            claimed: self.queue.inner.claimed.load(Ordering::Acquire),
            waiters: self.queue.try_waiter_census(),
            control_epoch: self.queue.inner.control_epoch.load(Ordering::Acquire),
            need_resched: self.need_resched(),
            snapshot_count: self.snapshot_count(),
            residencies,
            host_queued: self.queue.inner.host_queued.load(Ordering::Acquire),
            zone_held: self.queue.inner.zone_held_census(),
        }
    }

    pub fn snapshot_run_queue_rows(&self) -> Vec<(ThreadKey, ExecutionGeneration, bool)> {
        let mut rows = Vec::new();
        for cpu in &self.queue.inner.cpus {
            let state = cpu.state.lock();
            for row in &state.rows {
                rows.push((row.key.thread, row.key.generation, row.closing_authorized));
            }
        }
        rows
    }

    #[allow(clippy::type_complexity)]
    pub fn snapshot_executor_entries(
        &self,
    ) -> Vec<(
        ExecutorId,
        Option<ExecutorBinding>,
        u64,
        u64,
        Option<bool>,
        Option<bool>,
    )> {
        let state = self.executors.state.lock();
        state
            .entries
            .iter()
            .map(|(id, entry)| {
                (
                    *id,
                    entry.kick.current_binding(),
                    entry.control_observation_epoch.load(Ordering::Acquire),
                    entry.close_observation_epoch.load(Ordering::Acquire),
                    entry.kick.debug_need_resched(),
                    entry.kick.debug_hardware_kick_published(),
                )
            })
            .collect()
    }

    pub fn binding_for_thread(&self, thread: ThreadKey) -> Option<ExecutorBinding> {
        self.executors.binding_for_thread(thread)
    }

    /// Guest CPUs this scheduler places onto: the installed policy's
    /// `cpu_count()`, which is also the guest's `nproc`.
    pub fn cpu_count(&self) -> usize {
        self.queue.inner.cpus.len()
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    /// Threads currently CLAIMED by an executor.
    ///
    /// A claimed thread is neither a registry task nor a queued row, so it is
    /// invisible to both of the other liveness signals -- and a claim is
    /// exactly the state a thread is in from its quantum's exit boundary,
    /// through terminal address-space retirement, until `settle_exited` calls
    /// `finish_claim`. A carrier holding one is still working.
    pub fn claimed(&self) -> usize {
        self.queue.inner.claimed.load(Ordering::Acquire)
    }

    /// Claim boundaries this carrier has crossed: the ACTIVITY fingerprint
    /// that turns a claim from an unconditional liveness signal into a bounded
    /// one. See `RunQueueInner::claim_boundaries`.
    pub fn claim_boundaries(&self) -> u64 {
        self.queue.inner.claim_boundaries.load(Ordering::Acquire)
    }

    pub fn need_resched(&self) -> bool {
        let preemption = self.preemption.lock();
        preemption.has_pending_preemptions()
            || (self.queue.len() > 0 && self.executors.has_running())
            || preemption
                .residencies
                .values()
                .any(|res| zone_queued_on_cpu(self.kernel(), res.cpu) > 0)
    }

    pub fn snapshot_count(&self) -> u64 {
        self.snapshot_count.load(Ordering::Relaxed)
    }

    /// Whether this residency may continue after a guest boundary.
    pub fn should_preempt(&self, running: &RunnableThread) -> bool {
        // sched_setaffinity changes the live thread's mask during a syscall.
        // An excluded residency must settle even with an empty run queue:
        // queue demand is a fairness concern, not permission to return to an
        // excluded CPU. The next claim uses the ordinary affinity admission.
        if !running.thread().affinity().is_allowed(running.guest_cpu()) {
            return true;
        }
        let demand = self.queue.len() + zone_queued_on_cpu(self.kernel(), running.guest_cpu());
        self.preemption
            .lock()
            .should_preempt(&running.binding, demand)
    }

    /// Snapshot the active residency of an executor for diagnostics.
    pub fn binding_residency(&self, executor: ExecutorId) -> Option<BindingResidencySnapshot> {
        self.preemption.lock().binding_residency(executor)
    }

    /// Set a preemption reason on an executor's active residency.
    pub fn set_preemption_reason(&self, executor: ExecutorId, reasons: PreemptionReasons) -> bool {
        let changed = self
            .preemption
            .lock()
            .add_preemption_reason(executor, reasons);
        if changed {
            self.preemption_condvar.notify_all();
        }
        changed
    }

    /// Clear a preemption reason on an executor's active residency.
    pub fn clear_preemption_reason(
        &self,
        executor: ExecutorId,
        reasons: PreemptionReasons,
    ) -> bool {
        self.preemption
            .lock()
            .clear_preemption_reason(executor, reasons)
    }

    /// Carrier-timer policy hook. It emits only exact tokens captured from the
    /// current executor directory and every delivery revalidates the complete
    /// binding, so an epoch successor cannot consume a late preemption.
    pub fn request_preemption(&self) -> usize {
        let requests = {
            let mut preemption = self.preemption.lock();
            preemption.poll_due_requests()
        };
        let mut count = 0;
        for req in requests {
            if self.deliver_preemption(req) == DeliveryOutcome::Delivered {
                count += 1;
            }
        }
        count
    }

    /// Deliver a preemption request to an executor, validating exact ticket and binding.
    pub fn deliver_preemption(&self, req: PreemptionRequest) -> DeliveryOutcome {
        let state = self.executors.state.lock();
        if let Some(entry) = state.entries.get(&req.binding.executor()) {
            if let Some(current) = entry.kick.current_binding() {
                if current == req.binding {
                    let preemption = self.preemption.lock();
                    if let Some(res) = preemption.residencies.get(&req.binding.executor()) {
                        if res.ticket != req.ticket || res.binding != req.binding {
                            return DeliveryOutcome::Stale;
                        }
                    } else {
                        return DeliveryOutcome::Stale;
                    }
                    drop(preemption);
                    if entry.kick.deliver_exact(req.binding.token()) {
                        crate::event_ring::rec_sched_preempt(
                            req.binding.thread().serial.raw() as i32,
                            req.binding.executor().raw(),
                            req.reasons.bits(),
                        );
                        return DeliveryOutcome::Delivered;
                    } else {
                        return DeliveryOutcome::Coalesced;
                    }
                }
            }
        }
        DeliveryOutcome::Stale
    }

    /// Observe the exact wait predicate before its atomic unlock-and-park.
    /// Tests acquire the preemption lock through shutdown after receiving this
    /// notification, so they cannot race ahead of the actual wait.
    #[cfg(any(test, feature = "test-support"))]
    pub fn observe_preemption_waits(&self, observer: std::sync::mpsc::Sender<Option<Instant>>) {
        *self.preemption_wait_observer.lock() = Some(observer);
    }

    /// Advance a fixture's clock under the same mutex as unlock-and-park.
    /// This prevents a clock notification being lost between observing the
    /// deadline predicate and actually parking the driver.
    #[cfg(any(test, feature = "test-support"))]
    pub fn advance_preemption_test_clock(
        &self,
        clock: &ManualClock,
        duration: std::time::Duration,
    ) {
        let _preemption = self.preemption.lock();
        clock.advance(duration);
    }

    /// Wait for preemption work (deadline reached or shutdown).
    pub fn wait_preemption_work(&self) -> PreemptionWork {
        let mut preemption = self.preemption.lock();
        loop {
            if preemption.is_shutdown() {
                return PreemptionWork::Shutdown;
            }
            let due = preemption.poll_due_requests();
            if !due.is_empty() {
                return PreemptionWork::Due(due);
            }
            if let Some(deadline) = preemption.earliest_deadline() {
                let now = preemption.clock.now();
                if deadline <= now {
                    let due = preemption.poll_due_requests();
                    return PreemptionWork::Due(due);
                } else {
                    let timeout = deadline.duration_since(now);
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(observer) = self.preemption_wait_observer.lock().as_ref() {
                        let _ = observer.send(Some(deadline));
                    }
                    self.preemption_condvar.wait_for(&mut preemption, timeout);
                }
            } else {
                self.preemption_condvar.wait(&mut preemption);
            }
        }
    }

    /// Attach a preemption driver to this scheduler ([`PreemptionDriver`]).
    /// Attaching alone does not take fairness from EL1: only the driver's
    /// thread, once it runs, claims it (`RunningDriver`).
    fn attach_preemption_driver(self: &Arc<Self>) -> Result<(), PreemptionDriverError> {
        self.preemption.lock().attach_driver()?;
        self.kernel
            .attach_zone_demand_scheduler(Arc::downgrade(self));
        Ok(())
    }

    /// Detach the preemption driver from this scheduler, after it was
    /// stopped (which retired its fairness claim). A scheduler that never
    /// claimed fairness clears no other's claim.
    fn detach_preemption_driver(&self) {
        self.kernel.detach_zone_demand_scheduler(self);
        self.preemption.lock().detach_driver();
    }

    /// Claim fairness for the running driver under the same lock used by
    /// stop. Refusal leaves the zone untouched.
    fn claim_host_fairness(driver: &RunningDriver<'_>) -> Result<(), PreemptionDriverError> {
        let scheduler = driver.scheduler();
        let mut preemption = scheduler.preemption.lock();
        if scheduler.queue.inner.lifecycle() != QueueLifecycle::Open {
            return Err(PreemptionDriverError::SchedulerClosed);
        }
        if !preemption.is_driver_attached() || preemption.is_shutdown() {
            return Err(PreemptionDriverError::NotAttached);
        }
        if preemption.host_fairness.is_none() {
            let Some(token) = Kernel::claim_host_fairness(driver) else {
                return Err(PreemptionDriverError::FairnessZoneClaimed);
            };
            preemption.host_fairness = Some(HostFairnessOwner {
                kernel: Arc::clone(&scheduler.kernel),
                token,
            });
        }
        Ok(())
    }

    /// Re-anchor `running`'s fairness slice after an EL1 signal-delivery or
    /// `rt_sigreturn` transition was bounced by a pure-`FAIRNESS` kick before
    /// EL0 could retire an instruction (#4142).
    ///
    /// Takes `executors.state` before `preemption` (matching
    /// [`Self::deliver_preemption`]) so clearing `need_resched` and advancing
    /// the residency ticket are atomic against any in-flight delivery.
    pub fn refresh_fairness_slice_for_signal(
        &self,
        running: &RunnableThread,
        need_resched: &std::sync::atomic::AtomicBool,
    ) -> bool {
        let _executors = self.executors.state.lock();
        let mut preemption = self.preemption.lock();
        if !preemption.refresh_fairness_slice_for_signal(&running.binding) {
            return false;
        }
        need_resched.store(false, Ordering::Release);
        drop(preemption);
        drop(_executors);
        self.preemption_condvar.notify_all();
        true
    }

    /// Check if a preemption driver is attached to this scheduler.
    pub fn is_preemption_driver_attached(&self) -> bool {
        self.preemption.lock().is_driver_attached()
    }

    /// Stop the preemption driver loop, retiring its fairness claim at once
    /// ([`PreemptionState::stop_driver`]). Public callers stop it through
    /// [`Self::close`] or [`PreemptionDriver::shutdown`].
    fn stop_preemption_driver(&self) {
        let mut preemption = self.preemption.lock();
        preemption.stop_driver();
        self.preemption_condvar.notify_all();
    }

    pub fn note_syscall_boundary(&self, running: &RunnableThread) {
        if self.queue.len() == 0 && zone_queued_on_cpu(self.kernel(), running.guest_cpu()) == 0 {
            let mut preemption = self.preemption.lock();
            if let Some(res) = preemption.residencies.get_mut(&running.binding.executor()) {
                res.reasons.remove(PreemptionReasons::FAIRNESS);
            }
        }
    }

    pub fn close(&self) {
        self.queue.close();
        self.stop_preemption_driver();
    }

    /// Close admission, then retire unused birth capacity before waiting for
    /// executor drain. Unlike close(), this waits out registry publishers.
    /// Call without a registry guard; publishers must not depend on its return.
    pub fn close_and_retire_unused_birth_capacity(&self) {
        if self.queue.inner.lifecycle() == QueueLifecycle::Open {
            self.close();
        }
        // Unused submissions otherwise outlive the joins they prevent. Keep
        // the registry barrier outside nonblocking close's admission protocol.
        self.kernel.revoke_unused_thread_birth_capacity();
    }

    pub fn wait_closed(&self) {
        self.queue.wait_closed();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_close_census_gate(
        &self,
        arrived: std::sync::mpsc::Sender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    ) {
        self.queue.install_close_census_gate(arrived, resume);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_post_unpark_epoch_gate(&self, gate: std::sync::mpsc::Sender<()>) {
        self.queue.install_post_unpark_epoch_gate(gate);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_close_started_gate(&self, gate: Arc<std::sync::Barrier>) {
        self.queue.install_close_started_gate(gate);
    }

    #[cfg(test)]
    pub(crate) fn install_continuation_settlement_barriers(
        &self,
        at_clear: Arc<std::sync::Barrier>,
        release: Arc<std::sync::Barrier>,
    ) {
        *self.continuation_settlement_barriers.lock() = Some((at_clear, release));
    }

    #[cfg(test)]
    fn is_closing(&self) -> bool {
        self.queue.inner.wake_admissions.load(Ordering::Acquire) & RunQueueInner::CLOSING_BIT != 0
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn waiter_count(&self) -> usize {
        let state = self.queue.inner.state.lock();
        self.queue.waiter_count_locked(&state)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn closed_waiter_observations(&self) -> usize {
        self.queue.closed_waiter_observations()
    }

    #[cfg(test)]
    fn install_close_observation_gate(&self, gate: Arc<std::sync::Barrier>) {
        self.queue.install_close_observation_gate(gate);
    }

    #[cfg(test)]
    fn install_root_admission_gate(&self, gate: Arc<std::sync::Barrier>) {
        self.queue.install_root_admission_gate(gate);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_pre_park_gate(
        &self,
        arrived: Arc<std::sync::Barrier>,
        resume: Arc<std::sync::Barrier>,
    ) {
        self.queue.install_pre_park_gate(arrived, resume);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cpu_wake_ticket(&self, cpu_id: usize) -> u64 {
        self.queue.inner.cpus[cpu_id].state.lock().wake_ticket
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cpu_waiters(&self, cpu_id: usize) -> usize {
        self.queue.inner.cpus[cpu_id].state.lock().waiters
    }

    /// Non-destructive `findrunnable` steal probe: run the steal scan `cpu`
    /// would run, then put the row straight back. Exists so a test can assert
    /// what IS and IS NOT stealable without blocking in `take`.
    #[cfg(test)]
    pub(crate) fn steal_probe(&self, cpu: GuestCpuId) -> Option<ThreadKey> {
        let ClaimedRow { row, obligation } = self.queue.inner.try_steal(cpu)?;
        let key = row.key;
        let closing_authorized = row.closing_authorized;
        self.queue
            .inner
            .enqueue(row, closing_authorized, None)
            .expect("restore the probed row");
        drop(obligation);
        Some(key.thread)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    struct DrainObservationGate {
        skip: usize,
        arrived: std::sync::mpsc::Sender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    }

    thread_local! {
        static DRAIN_OBSERVATION_GATE: std::cell::RefCell<Option<DrainObservationGate>> = const { std::cell::RefCell::new(None) };
        static AUTHORITY_RELEASED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn after_first_drain_work_sample() {
        let gate = DRAIN_OBSERVATION_GATE.with_borrow_mut(|configured| {
            let gate = configured.as_mut()?;
            if gate.skip > 0 {
                gate.skip -= 1;
                return None;
            }
            configured.take()
        });
        if let Some(gate) = gate {
            gate.arrived.send(()).unwrap();
            gate.resume.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }

    pub(super) fn after_authority_release() {
        AUTHORITY_RELEASED.with_borrow_mut(|configured| {
            if let Some(released) = configured.take() {
                released.send(()).unwrap();
            }
        });
    }

    use carrick_abi::LinuxCloneFlags;
    /// Pin every placement to guest CPU 0.
    ///
    /// The wake-chain tests need a burst that placement CANNOT spread, and
    /// after the claimability gate the way to get a row onto a queue is
    /// publication — which places through the policy. Forcing the CPU is
    /// therefore the policy's job, not a second enqueue entry point.
    #[derive(Debug)]
    struct PinToCpuZero(usize);

    impl carrick_hal::SchedulingPolicy for PinToCpuZero {
        fn cpu_count(&self) -> usize {
            self.0
        }

        fn select_cpu(&self, _placement: &carrick_hal::TaskPlacement<'_>) -> GuestCpuId {
            GuestCpuId::new(0)
        }
    }

    use carrick_hal::ThreadId;
    use carrick_hal::threaded::{Aarch64TaskCpuStateV1, GuestCpuState};

    use super::{
        CpuAffinity, ExactWakeTarget, ExecutorBinding, ExecutorKick, ExecutorKickToken, GuestCpuId,
        GuestCpuPolicy, QueueKey, RunQueueError, Scheduler, SchedulerGenerationObserver,
        SchedulerGenerationTransition, SettlementDisposition, TrapError, WakeDisposition,
    };
    use crate::compat::SyscallArgs;
    use crate::dispatch::SyscallRequest;
    use crate::kernel::continuation::{
        BlockedContinuation, CarrierWaitService, ContinuationCapture, RestartClass,
    };
    use crate::kernel::objects::{BlockedReason, MigratableTaskState, ThreadExecutionState};
    use crate::kernel::{ClonePlan, Kernel, KernelContext, LinuxWaitStatus, RootBootstrap};

    fn bootstrap(pid: i32) -> (Arc<Kernel>, KernelContext) {
        let input = RootBootstrap::for_reference_model(
            pid,
            ThreadId::synthetic_for_tests(pid),
            "scheduler test".to_owned(),
        )
        .expect("bootstrap input");
        Kernel::bootstrap_root(input).expect("kernel")
    }

    fn sibling(kernel: &Arc<Kernel>, parent: &KernelContext, host_tid: i32) -> KernelContext {
        let plan = ClonePlan::from_flags(
            LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
        )
        .expect("thread clone plan");
        kernel
            .reserve_thread_clone(parent, plan, None)
            .expect("reserve sibling")
            .prepare(ThreadId::synthetic_for_tests(host_tid))
            .expect("prepare sibling")
            .commit()
            .expect("publish sibling")
            .start_thread()
            .expect("start sibling")
            .into_context()
    }

    fn process_child(
        kernel: &Arc<Kernel>,
        parent: &KernelContext,
        host_tid: i32,
        name: &str,
    ) -> KernelContext {
        kernel
            .fork_task(
                parent,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("process fork plan"),
                ThreadId::synthetic_for_tests(host_tid),
                name.to_owned(),
                None,
            )
            .expect("fork process child")
    }

    #[test]
    fn process_birth_submission_is_reserved_before_birth_and_cannot_adopt_a_peer() {
        let (kernel, root) = bootstrap(12_497);
        let peer = process_child(&kernel, &root, 9_497, "birth-submission-peer");
        let peer_sibling = sibling(&kernel, &peer, 9_498);
        let scheduler = Scheduler::new(kernel.clone());
        let reservation = kernel
            .reserve_thread_clone(
                &root,
                ClonePlan::from_flags(
                    LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap();
        let submission = scheduler
            .reserve_process_birth(root.task(), reservation.key())
            .expect("process owner reserves submission before Born");
        let child = reservation
            .prepare(ThreadId::synthetic_for_tests(9_499))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        let generation = scheduler
            .publish_initial_task_state_gated(child.thread(), task_state(&child, 501))
            .unwrap();
        assert_eq!(generation, super::ExecutionGeneration::INITIAL);
        let submission = submission
            .activate(&scheduler, peer_sibling.thread())
            .expect_err("peer cannot consume owner submission");
        let authority = submission
            .activate(&scheduler, child.thread())
            .expect("exact birth consumes its process grant without a driver grant");
        assert_eq!(authority.thread_key(), child.thread().key());
        assert_eq!(scheduler.queued_len(), 0);
        assert!(root.exact_thread_is_live());
        assert!(peer.exact_thread_is_live());
        scheduler.close();
        assert!(
            scheduler
                .reserve_process_birth(peer.task(), peer_sibling.thread().key())
                .is_err(),
            "closing cannot admit another birth capacity"
        );
        drop(authority);
        scheduler.wait_closed();
    }

    fn task_state(context: &KernelContext, marker: u64) -> MigratableTaskState {
        let mm = context.shared().mm().id();
        MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(Aarch64TaskCpuStateV1 {
                gprs: std::array::from_fn(|index| marker + index as u64),
                pc: marker + 0x1000,
                pstate: marker + 0x2000,
                trap_pc: marker + 0x2100,
                trap_pstate: marker + 0x2200,
                sp_el0: marker + 0x3000,
                elr_el1: marker + 0x3100,
                spsr_el1: marker + 0x3200,
                ttbr0: marker + 0x4000,
                ttbr1: marker + 0x5000,
                tcr: marker + 0x6000,
                sctlr_el1: marker + 0x6100,
                mair_el1: marker + 0x6200,
                vbar_el1: marker + 0x6300,
                cpacr_el1: marker + 0x6400,
                cntkctl_el1: marker + 0x6500,
                tpidr_el1: marker + 0x6600,
                actlr_el1: marker + 0x7000,
                tpidr_el0: marker + 0x8000,
                tpidrro_el0: marker + 0x9000,
                contextidr_el1: marker + 0xa000,
                vregs: std::array::from_fn(|index| marker as u128 + index as u128),
                fpsr: marker as u32,
                fpcr: marker as u32 + 1,
                pending_resume_pc: Some(marker + 0xb000),
                last_syscall_nr: Some(marker),
                last_syscall_orig_x0: marker + 2,
                last_fault_esr: marker + 3,
                last_exit_class: marker,
                is_forked_child: false,
                syscall_continuation: None,
                mm_generation: mm.raw(),
                asid_generation: mm.raw(),
            }),
            mm,
            asid_generation: mm.raw(),
        }
    }

    fn publish(context: &KernelContext, marker: u64) {
        context
            .thread()
            .publish_initial_task_state(task_state(context, marker))
            .expect("publish task state");
    }

    /// Records every wake rejection the scheduler classifies, so a test can
    /// assert the REASON and not merely that a wake failed.
    #[derive(Debug, Default)]
    struct RecordingWakeAuditor {
        rejections: parking_lot::Mutex<
            Vec<(
                crate::kernel::objects::TaskKey,
                crate::observe::WakeRejectionReason,
            )>,
        >,
    }

    impl crate::observe::KernelAuditor for RecordingWakeAuditor {
        fn wake_rejected(
            &self,
            target: crate::kernel::objects::TaskKey,
            reason: crate::observe::WakeRejectionReason,
        ) -> crate::observe::AuditVerdict {
            self.rejections.lock().push((target, reason));
            crate::observe::AuditVerdict::Continue
        }
    }

    /// A wake aimed at a task that has exited but not yet been waited for is
    /// `Exited`, never `Reaped`.
    ///
    /// The classification used to read LIST MEMBERSHIP: a target found among
    /// `state.retired_threads` or `state.zombies` was reported as `Reaped`.
    /// Both are backwards. A retired thread's task may still be live, and a
    /// zombie is exited-but-not-yet-waited-for, so in both cases the identity
    /// is still owned by the graph -- nothing has been reaped, and the wake is
    /// the ordinary lost race Linux drops on the floor. `NoWakeOfReapedTask`
    /// aborts on `Reaped`, so under load this ended carriers whose guest
    /// output matched the Docker oracle line for line (`mqnotifycrossproc`).
    ///
    /// This exercises the RETIRED-THREAD arm, the one the probe hit: exiting
    /// the child retires its leader thread and leaves the task a zombie, so
    /// the wake resolves through `state.retired_threads` and the verdict turns
    /// on whether anything still owns `retired._task`.
    #[test]
    fn a_wake_of_staged_exit_or_zombie_is_classified_exited_not_reaped() {
        let (kernel, root) = bootstrap(12_461);
        let child = process_child(&kernel, &root, 9_461, "wake-audit-target");
        let child_thread = child.thread().key();
        let child_task = child.task().key();

        let recorder = Arc::new(RecordingWakeAuditor::default());
        kernel.set_auditors(Arc::new(crate::observe::auditor::AuditorChain::new(vec![
            Arc::clone(&recorder) as Arc<dyn crate::observe::KernelAuditor>,
        ])));

        drop(child);
        let retired = kernel
            .prepare_task_exit_key(child_task, LinuxWaitStatus::from_wait_encoding(0), None)
            .unwrap()
            .retire_notifying(|_| {})
            .unwrap();
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let staged_wake = scheduler.wake(child_thread);
        retired.publish().unwrap();
        assert!(staged_wake.is_err(), "staged exit is no longer runnable");
        assert!(!kernel.task_is_live(child_task.id), "the child is a zombie");
        assert!(kernel.task_exists(child_task.id), "not yet waited for");

        assert!(
            scheduler.wake(child_thread).is_err(),
            "a zombie's thread cannot be made runnable"
        );
        assert_eq!(
            *recorder.rejections.lock(),
            vec![(child_task, crate::observe::WakeRejectionReason::Exited); 2]
        );
    }

    #[test]
    fn wake_exact_of_reaped_task_is_dropped_as_pending_without_audit() {
        let (kernel, root) = bootstrap(12_462);
        let child = process_child(&kernel, &root, 9_462, "wake-exact-reaped");
        let child_thread = child.thread().key();
        let child_task = child.task().key();

        let recorder = Arc::new(RecordingWakeAuditor::default());
        kernel.set_auditors(Arc::new(crate::observe::auditor::AuditorChain::new(vec![
            Arc::clone(&recorder) as Arc<dyn crate::observe::KernelAuditor>,
        ])));

        drop(child);
        kernel
            .exit_task_key_eventually(child_task, LinuxWaitStatus::from_wait_encoding(0))
            .expect("exit the child");
        kernel
            .wait_child(
                root.task().key().id,
                Some(child_task.id),
                crate::kernel::WaitMode::Consume,
            )
            .expect("reap the child");
        assert!(!kernel.task_exists(child_task.id), "the child is reaped");

        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let target = ExactWakeTarget::new(
            child_task,
            child_thread,
            crate::kernel::objects::ExecutionGeneration::INITIAL,
        );
        let disposition = scheduler
            .wake_exact(target)
            .expect("wake_exact should not fail");
        assert_eq!(disposition, WakeDisposition::Pending);
        assert!(
            recorder.rejections.lock().is_empty(),
            "wake_exact of a reaped task must not trigger auditor rejection: {:?}",
            *recorder.rejections.lock()
        );
    }

    #[test]
    fn wake_exact_of_live_task_with_stale_generation_is_dropped_without_audit() {
        let (kernel, root) = bootstrap(12_463);
        let child = process_child(&kernel, &root, 9_463, "wake-exact-stale");
        let child_thread = child.thread().key();
        let child_task = child.task().key();
        child
            .thread()
            .publish_initial_task_state(task_state(&child, 0x12463))
            .expect("initial task state");

        let recorder = Arc::new(RecordingWakeAuditor::default());
        kernel.set_auditors(Arc::new(crate::observe::auditor::AuditorChain::new(vec![
            Arc::clone(&recorder) as Arc<dyn crate::observe::KernelAuditor>,
        ])));

        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let target = ExactWakeTarget::new(
            child_task,
            child_thread,
            crate::kernel::objects::ExecutionGeneration::from_raw(9999),
        );
        let disposition = scheduler
            .wake_exact(target)
            .expect("wake_exact should not fail");
        assert_eq!(disposition, WakeDisposition::Pending);
        assert!(
            recorder.rejections.lock().is_empty(),
            "wake_exact with stale generation must not trigger auditor rejection: {:?}",
            *recorder.rejections.lock()
        );
    }

    #[test]
    fn wake_exact_of_live_task_matching_generation_delivers_wake() {
        let (kernel, root) = bootstrap(12_464);
        let child = process_child(&kernel, &root, 9_464, "wake-exact-live");
        let child_thread = child.thread().key();
        let child_task = child.task().key();
        let child_gen = child
            .thread()
            .publish_initial_task_state(task_state(&child, 0x12464))
            .expect("initial task state");

        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let target = ExactWakeTarget::new(child_task, child_thread, child_gen);
        let disposition = scheduler
            .wake_exact(target)
            .expect("wake_exact should succeed");
        assert_eq!(disposition, WakeDisposition::Queued);
    }

    /// The zone publisher has captured the exact thread key, but the task
    /// is reaped before it can publish readiness and issue its scheduler wake.
    #[test]
    fn a_deferred_zone_handback_does_not_audit_a_reaped_target() {
        let (kernel, root) = bootstrap(12_465);
        let child = process_child(&kernel, &root, 9_465, "zone-handback-reaped");
        let captured_key = child.thread().key();
        let child_task = child.task().key();
        let zone = HeapZone::new();
        let id = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: captured_key.tid.raw() as u64,
                serial: captured_key.serial.raw(),
                mm: 7,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let captured_record = zone.record_ref(id);
        let recorder = Arc::new(RecordingWakeAuditor::default());
        kernel.set_auditors(Arc::new(crate::observe::auditor::AuditorChain::new(vec![
            Arc::clone(&recorder) as Arc<dyn crate::observe::KernelAuditor>,
        ])));
        drop(child);
        kernel
            .exit_task_key_eventually(child_task, LinuxWaitStatus::from_wait_encoding(0))
            .unwrap();
        kernel
            .wait_child(
                root.task().key().id,
                Some(child_task.id),
                crate::kernel::WaitMode::Consume,
            )
            .unwrap();
        assert!(!kernel.task_exists(child_task.id));
        // The real continuation may have retired/reused its record while
        // this already-captured thread key was waiting for publication.
        zone.free_record(id);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        scheduler.publish_zone_thread_handback(captured_record, captured_key);
        assert!(
            recorder.rejections.lock().is_empty(),
            "late zone handback must not issue an untyped wake: {:?}",
            *recorder.rejections.lock()
        );
        assert_eq!(scheduler.queued_len(), 0);
    }

    #[test]
    fn zone_handback_authenticates_the_registered_continuation() {
        let (kernel, root) = bootstrap(12_466);
        publish(&root, 31);
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
        let service = CarrierWaitService::new(Arc::clone(&scheduler));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(root.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        let record = carrick_el1_abi::RecordRef {
            id: carrick_el1_abi::RecordId::from_raw(1).unwrap(),
            incarnation: 7,
        };
        let current = root
            .task_binding()
            .capture(root.thread().key().tid)
            .unwrap();
        let continuation = BlockedContinuation::from_zone_park(
            ContinuationCapture::from_lease(
                &current,
                running.lease(),
                SyscallRequest::new(98, SyscallArgs([0; 6])),
                RestartClass::Never,
            )
            .unwrap(),
            crate::kernel::continuation::ZoneWait::for_test_placeholder(record, 1),
            None,
        );
        let id = continuation.id();
        let mut registration = service.prepare_registration(&continuation);
        service.enroll(&mut registration).unwrap();
        scheduler
            .settle_blocked_continuation(running, continuation, registration)
            .unwrap();
        let generation = root.thread().execution_state().generation().unwrap();
        let other = carrick_el1_abi::RecordRef {
            incarnation: 8,
            ..record
        };
        assert!(root.thread().prepare_zone_handback(other).is_none());
        assert_eq!(scheduler.queued_len(), 0);
        let target = root.thread().prepare_zone_handback(record).unwrap();
        assert_eq!(
            target,
            ExactWakeTarget::new(root.task().key(), root.thread().key(), generation)
                .for_continuation(id)
        );
        assert_eq!(
            scheduler.wake_exact(target).unwrap(),
            WakeDisposition::Queued
        );
        assert_eq!(scheduler.queued_len(), 1);
    }

    #[test]
    fn zone_handback_before_registration_kicks_the_running_owner_once() {
        let (kernel, root) = bootstrap(12_467);
        publish(&root, 32);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kick.clone()).unwrap();
        scheduler.make_runnable(root.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        let record = carrick_el1_abi::RecordRef {
            id: carrick_el1_abi::RecordId::from_raw(1).unwrap(),
            incarnation: 9,
        };
        scheduler.publish_zone_thread_handback(record, root.thread().key());
        assert_eq!(kick.tokens.lock().len(), 1);
        assert_eq!(scheduler.queued_len(), 0);
        assert!(matches!(
            root.thread().execution_state(),
            ThreadExecutionState::Running {
                wake_pending: true,
                ..
            }
        ));
        scheduler.settle_exited(running).unwrap();
    }

    #[derive(Debug, Default)]
    struct RecordingKick {
        binding: parking_lot::Mutex<Option<super::ExecutorBinding>>,
        tokens: parking_lot::Mutex<Vec<ExecutorKickToken>>,
    }

    impl ExecutorKick for RecordingKick {
        fn try_bind(&self, binding: super::ExecutorBinding) -> bool {
            let mut current = self.binding.lock();
            if current.is_some() {
                return false;
            }
            *current = Some(binding);
            true
        }

        fn unbind(&self, binding: super::ExecutorBinding) {
            let mut current = self.binding.lock();
            if *current == Some(binding) {
                *current = None;
            }
        }

        fn rebind_exact_with(
            &self,
            predecessor: super::ExecutorBinding,
            successor: super::ExecutorBinding,
            publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            let mut current = self.binding.lock();
            if *current != Some(predecessor) {
                return false;
            }
            if !publish() {
                return false;
            }
            *current = Some(successor);
            true
        }

        fn deliver_exact(&self, token: ExecutorKickToken) -> bool {
            let current = self.binding.lock();
            if (*current).map(super::ExecutorBinding::token) != Some(token) {
                return false;
            }
            self.tokens.lock().push(token);
            true
        }

        fn current_binding(&self) -> Option<super::ExecutorBinding> {
            *self.binding.lock()
        }
    }

    #[derive(Debug)]
    struct BarrierKick {
        entered: Arc<Barrier>,
        resume: Arc<Barrier>,
        binding: parking_lot::Mutex<Option<super::ExecutorBinding>>,
        tokens: parking_lot::Mutex<Vec<ExecutorKickToken>>,
    }

    impl ExecutorKick for BarrierKick {
        fn try_bind(&self, binding: super::ExecutorBinding) -> bool {
            let mut current = self.binding.lock();
            if current.is_some() {
                return false;
            }
            *current = Some(binding);
            true
        }

        fn unbind(&self, binding: super::ExecutorBinding) {
            let mut current = self.binding.lock();
            if *current == Some(binding) {
                *current = None;
            }
        }

        fn rebind_exact_with(
            &self,
            predecessor: super::ExecutorBinding,
            successor: super::ExecutorBinding,
            publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            let mut current = self.binding.lock();
            if *current != Some(predecessor) {
                return false;
            }
            if !publish() {
                return false;
            }
            *current = Some(successor);
            true
        }

        fn deliver_exact(&self, token: ExecutorKickToken) -> bool {
            self.entered.wait();
            self.resume.wait();
            let current = self.binding.lock();
            if (*current).map(super::ExecutorBinding::token) != Some(token) {
                return false;
            }
            self.tokens.lock().push(token);
            true
        }

        fn current_binding(&self) -> Option<super::ExecutorBinding> {
            *self.binding.lock()
        }
    }

    #[test]
    fn blocked_wake_queues_exactly_one_row_for_the_next_generation() {
        let (kernel, context) = bootstrap(12_100);
        publish(&context, 1);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        assert_eq!(
            scheduler.make_runnable(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        let running = scheduler.take(&executor).unwrap();
        let first = running.generation();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();

        assert_eq!(
            scheduler.wake(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        assert_eq!(scheduler.queued_len(), 1);
        let next = scheduler.take(&executor).unwrap();
        assert_eq!(next.generation().raw(), first.raw() + 2);
        scheduler.settle_exited(next).unwrap();
    }

    /// A delayed unload may leave the old MM's host port live after its
    /// executor has offered the vCPU to another process. The successor parks
    /// on that exact release and frees the only execution lane for a third
    /// runnable process; the owner need not run to make that process progress.
    #[test]
    fn slot_install_before_owner_release_parks_and_lends_the_only_executor() {
        use crate::kernel::mm_occupancy::{
            HostExecutionSlot, MmOccupancy, MmOccupancyError, SlotVacancyEnrollment,
            subscribe_slot_vacancy,
        };

        let (kernel, owner_context) = bootstrap(12_451);
        let successor = process_child(&kernel, &owner_context, 22_451, "successor");
        let helper = process_child(&kernel, &owner_context, 22_452, "helper");
        publish(&successor, 451);
        publish(&helper, 452);
        let scheduler = Arc::new(Scheduler::new_with_policy(
            kernel,
            Arc::new(GuestCpuPolicy::new(1)),
        ));
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kick.clone()).unwrap();
        let slot = HostExecutionSlot::allocate().unwrap();
        let owner_mm = owner_context.shared().mm().id();
        let successor_mm = successor.shared().mm().id();
        let owner_fence = Arc::new(carrick_thread::fork_quiesce::PtQuiesce::new());
        let successor_fence = Arc::new(carrick_thread::fork_quiesce::PtQuiesce::new());
        let registry: Arc<dyn carrick_hal::VcpuRegistry> =
            Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let owner_ready = Barrier::new(2);
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        thread::scope(|scope| {
            let slot_ref = &slot;
            let owner_registry = Arc::clone(&registry);
            let owner_ready_ref = &owner_ready;
            let owner = scope.spawn(move || {
                let occupied = MmOccupancy::install_registered_for_test(
                    slot_ref.slot(),
                    owner_mm,
                    &owner_fence,
                    owner_registry,
                    ThreadId::synthetic_for_tests(32_451),
                )
                .unwrap();
                owner_ready_ref.wait();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                drop(occupied);
            });
            owner_ready.wait();

            scheduler.make_runnable(successor.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert_eq!(running.thread().key(), successor.thread().key());
            let install = MmOccupancy::install_registered_for_test(
                slot.slot(),
                successor_mm,
                &successor_fence,
                Arc::clone(&registry),
                ThreadId::synthetic_for_tests(32_452),
            );
            assert!(matches!(install, Err(MmOccupancyError::SlotBusy { .. })));

            let wake_scheduler = Arc::clone(&scheduler);
            let successor_key = successor.thread().key();
            let enrollment = subscribe_slot_vacancy(
                slot.slot(),
                Arc::new(move || {
                    wake_scheduler
                        .wake(successor_key)
                        .expect("wake released slot waiter");
                }),
            );
            let SlotVacancyEnrollment::Waiting(subscription) = enrollment else {
                panic!("owner has not unloaded yet");
            };
            scheduler
                .settle_blocked(running, BlockedReason::HostWait)
                .unwrap();
            assert!(kick.current_binding().is_none(), "park freed its executor");

            scheduler.make_runnable(helper.thread().key()).unwrap();
            let helper_running = scheduler.try_take(&executor).unwrap().expect(
                "a different process runs on the same executor before the slot owner releases",
            );
            assert_eq!(helper_running.thread().key(), helper.thread().key());
            scheduler.settle_exited(helper_running).unwrap();
            assert!(scheduler.try_take(&executor).unwrap().is_none());

            release_tx.send(()).unwrap();
            owner.join().unwrap();
            let resumed = scheduler
                .try_take(&executor)
                .unwrap()
                .expect("slot release wakes the parked successor");
            assert_eq!(resumed.thread().key(), successor_key);
            let admitted = MmOccupancy::install_registered_for_test(
                slot.slot(),
                successor_mm,
                &successor_fence,
                Arc::clone(&registry),
                ThreadId::synthetic_for_tests(32_452),
            )
            .expect("successor installs after the exact owner releases");
            drop(admitted);
            scheduler.settle_exited(resumed).unwrap();
            drop(subscription);
        });
    }

    #[test]
    fn control_wake_during_guest_retry_does_not_invent_a_blocked_continuation() {
        let (kernel, context) = bootstrap(12_101);
        publish(&context, 1);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::ChildState)
            .unwrap();

        assert_eq!(
            scheduler.wake_control(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        let retry_attempt = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(retry_attempt, BlockedReason::HostWait)
            .unwrap();
        assert_eq!(
            scheduler.queued_len(),
            0,
            "an active control quantum must park until the fork retry subscription fires"
        );
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Blocked {
                reason: BlockedReason::HostWait,
                ..
            }
        ));

        assert_eq!(
            scheduler.wake_control(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        let completed_retry = scheduler.take(&executor).unwrap();
        let quantum = context
            .thread()
            .finish_scheduler_control_quantum(context.thread().key())
            .expect("finish retried control quantum");
        assert_eq!(
            quantum.blocked_reason, None,
            "a fork/clone retry owns its phase state and has no deferred blocked continuation"
        );
        scheduler.settle_exited(completed_retry).unwrap();
    }

    #[test]
    fn close_between_blocked_transition_and_enqueue_cannot_strand_runnable_generation() {
        let (kernel, context) = bootstrap(12_115);
        publish(&context, 20);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();

        let pending = scheduler
            .begin_wake(context.thread().key())
            .expect("wake admission precedes thread transition");
        let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
        let close_scheduler = Arc::clone(&scheduler);
        let close = thread::spawn(move || {
            close_scheduler.close();
            close_scheduler.wait_closed();
            closed_tx.send(()).unwrap();
        });
        while !scheduler.is_closing() {
            thread::yield_now();
        }
        assert!(matches!(
            closed_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));

        assert_eq!(
            scheduler.commit_wake(pending).unwrap(),
            WakeDisposition::Queued
        );
        let resumed = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(resumed).unwrap();
        closed_rx.recv().unwrap();
        close.join().unwrap();
    }

    #[test]
    fn post_close_blocked_wake_is_rejected_without_changing_blocked_state() {
        let (kernel, context) = bootstrap(12_116);
        publish(&context, 21);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        let blocked = context.thread().execution_state();
        scheduler.close();
        scheduler.wait_closed();

        assert!(scheduler.wake(context.thread().key()).is_err());
        assert_eq!(context.thread().execution_state(), blocked);
        assert_eq!(scheduler.queued_len(), 0);
    }

    #[test]
    fn wake_racing_switch_out_is_durable_and_settles_runnable_once() {
        let (kernel, context) = bootstrap(12_101);
        publish(&context, 2);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        context.thread().begin_switch_out(running.lease()).unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let wake_scheduler = Arc::clone(&scheduler);
        let wake_key = context.thread().key();
        let wake_barrier = Arc::clone(&barrier);
        let wake = thread::spawn(move || {
            wake_barrier.wait();
            wake_scheduler.wake(wake_key)
        });
        let settle_scheduler = Arc::clone(&scheduler);
        let settle_barrier = Arc::clone(&barrier);
        let settle = thread::spawn(move || {
            settle_barrier.wait();
            settle_scheduler.settle_blocked(running, BlockedReason::HostWait)
        });
        barrier.wait();
        wake.join().unwrap().unwrap();
        settle.join().unwrap().unwrap();

        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Runnable { .. }
        ));
        assert_eq!(scheduler.queued_len(), 1);
        let resumed = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(resumed).unwrap();
    }

    #[test]
    fn two_concurrent_wakes_coalesce_to_one_exact_row() {
        let (kernel, context) = bootstrap(12_102);
        publish(&context, 3);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let mut wakes = Vec::new();
        for _ in 0..2 {
            let scheduler = Arc::clone(&scheduler);
            let barrier = Arc::clone(&barrier);
            let key = context.thread().key();
            wakes.push(thread::spawn(move || {
                barrier.wait();
                scheduler.wake(key)
            }));
        }
        barrier.wait();
        for wake in wakes {
            wake.join().unwrap().unwrap();
        }

        assert_eq!(scheduler.queued_len(), 1);
        let resumed = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(resumed).unwrap();
    }

    #[test]
    fn runnable_wake_is_idempotent_and_never_duplicates_the_row() {
        let (kernel, context) = bootstrap(12_103);
        publish(&context, 4);
        let scheduler = Scheduler::new(kernel);
        assert_eq!(
            scheduler.make_runnable(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        assert_eq!(
            scheduler.wake(context.thread().key()).unwrap(),
            WakeDisposition::Coalesced
        );
        assert_eq!(scheduler.queued_len(), 1);
    }

    #[test]
    fn a_duplicate_exact_publication_coalesces_onto_the_queued_row() {
        // Publication of an exact `(thread, generation)` row is idempotent for
        // the same reason `wake` is: the run queue is keyed by that pair and
        // holds at most one row for it. Rejecting the second publication made
        // a wake that beat an activation into the queue kill the guest
        // process, and it did so wearing the `SubmissionRejected` message
        // "new root submissions are rejected while the run queue is closing"
        // on a run whose run queue was demonstrably `open`.
        let (kernel, context) = bootstrap(12_113);
        publish(&context, 21);
        let scheduler = Scheduler::new(kernel);
        let generation = context.thread().execution_state().generation().unwrap();
        let authority = scheduler
            .admit_root(context.thread().key(), generation)
            .expect("admit the exact root authority");
        authority
            .publication_handle()
            .publish(&scheduler, Arc::clone(context.thread()))
            .expect("first publication of the exact row");
        authority
            .publication_handle()
            .publish(&scheduler, Arc::clone(context.thread()))
            .expect("a second publication of the same exact row coalesces");
        assert_eq!(scheduler.queued_len(), 1);
    }

    #[test]
    fn stale_thread_key_and_tid_reuse_lookalike_are_rejected() {
        let (kernel, context) = bootstrap(12_104);
        let other = sibling(&kernel, &context, 22_104);
        publish(&context, 5);
        publish(&other, 6);
        let scheduler = Scheduler::new(kernel);
        let key = context.thread().key();
        let lookalike = crate::kernel::ThreadKey {
            tid: key.tid,
            serial: other.thread().key().serial,
        };

        assert!(scheduler.wake(lookalike).is_err());
        assert!(
            scheduler
                .admit_root(
                    lookalike,
                    context.thread().execution_state().generation().unwrap()
                )
                .is_err()
        );
        assert_eq!(scheduler.queued_len(), 0);
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Runnable { .. }
        ));
    }

    #[test]
    fn current_exited_generation_cannot_admit_root_authority() {
        let (kernel, context) = bootstrap(12_120);
        publish(&context, 28);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(running).unwrap();
        let exited_generation = context.thread().execution_state().generation().unwrap();

        assert!(
            scheduler
                .admit_root(context.thread().key(), exited_generation)
                .is_err()
        );
    }

    #[test]
    fn current_failed_generation_cannot_admit_root_authority() {
        let (kernel, context) = bootstrap(12_121);
        publish(&context, 29);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let mut running = scheduler.take(&executor).unwrap();
        let lease = running.take_lease();
        context
            .thread()
            .fail_from_executor(
                lease,
                crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
            )
            .unwrap();
        scheduler.executors.unbind(running.binding);
        running.finish_claim();
        let failed_generation = context.thread().execution_state().generation().unwrap();

        assert!(
            scheduler
                .admit_root(context.thread().key(), failed_generation)
                .is_err()
        );
    }

    #[test]
    fn close_winning_root_admission_race_publishes_no_stale_authority() {
        let (kernel, context) = bootstrap(12_122);
        publish(&context, 30);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        let generation = running.generation();
        let gate = Arc::new(Barrier::new(2));
        scheduler.install_root_admission_gate(Arc::clone(&gate));
        let admission_scheduler = Arc::clone(&scheduler);
        let key = context.thread().key();
        let admission = thread::spawn(move || admission_scheduler.admit_root(key, generation));

        gate.wait();
        let exit_scheduler = Arc::clone(&scheduler);
        let exit = thread::spawn(move || exit_scheduler.settle_exited(running));
        scheduler.close();
        assert!(scheduler.is_closing());
        gate.wait();

        assert!(admission.join().unwrap().is_err());
        exit.join().unwrap().unwrap();
        scheduler.wait_closed();
    }

    #[test]
    fn running_wake_emits_one_exact_kick_after_the_transition_unlocks() {
        let (kernel, context) = bootstrap(12_105);
        publish(&context, 7);
        let scheduler = Scheduler::new(kernel);
        let kicks = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kicks.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();

        assert_eq!(
            scheduler.wake(context.thread().key()).unwrap(),
            WakeDisposition::Kicked
        );
        let tokens = kicks.tokens.lock();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].thread(), context.thread().key());
        assert_eq!(tokens[0].generation(), running.generation());
        assert_eq!(tokens[0].executor(), running.executor());
        assert_eq!(tokens[0].executor_epoch(), running.executor_epoch());
        drop(tokens);
        scheduler.settle_exited(running).unwrap();
    }

    #[test]
    fn switching_out_wake_never_kicks_old_executor_and_forces_runnable_settlement() {
        let (kernel, context) = bootstrap(12_106);
        publish(&context, 8);
        let scheduler = Scheduler::new(kernel);
        let kicks = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kicks.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        context.thread().begin_switch_out(running.lease()).unwrap();

        assert_eq!(
            scheduler.wake(context.thread().key()).unwrap(),
            WakeDisposition::Pending
        );
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        assert!(kicks.tokens.lock().is_empty());
        assert_eq!(scheduler.queued_len(), 1);
        let resumed = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(resumed).unwrap();
    }

    #[test]
    fn late_kick_token_cannot_affect_the_executor_epoch_successor() {
        let (kernel, context) = bootstrap(12_107);
        publish(&context, 9);
        let scheduler = Scheduler::new(kernel);
        let kicks = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kicks.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let first = scheduler.take(&executor).unwrap();
        let delayed = scheduler.decide_wake(context.thread().key()).unwrap();
        scheduler.settle_runnable(first).unwrap();
        let successor = scheduler.take(&executor).unwrap();

        assert_eq!(
            scheduler.deliver_wake(delayed).unwrap(),
            WakeDisposition::Pending
        );
        assert!(kicks.tokens.lock().is_empty());
        scheduler.settle_exited(successor).unwrap();
    }

    #[test]
    fn exec_rebind_rejects_old_full_token_and_accepts_successor_token() {
        let (kernel, first) = bootstrap(11_074);
        publish(&first, 74);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        scheduler.make_runnable(first.thread().key()).unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let predecessor = running.binding;
        let old_token = predecessor.token();
        let prepared = kernel
            .prepare_exec_with_registry_id(
                &first,
                ThreadId::synthetic_for_tests(21_074),
                kernel.issue_exec_mm().unwrap(),
                None,
            )
            .unwrap();
        let old_lease = running.take_lease();
        first.thread().exit_from_executor(old_lease).unwrap();
        let committed = kernel.commit_exec_transition(prepared, None).unwrap();
        let replacement = committed.context().retain_exact();
        let replacement_mm = replacement.shared().mm().id();
        let committed = committed
            .attach_successor_asid_generation(replacement_mm, replacement_mm.raw())
            .unwrap();
        replacement
            .thread()
            .publish_initial_task_state(task_state(&replacement, 75))
            .unwrap();
        let replacement_lease = replacement
            .thread()
            .claim_runnable(registration.id())
            .unwrap();
        scheduler
            .retarget_running_exec(&mut running, committed, replacement_lease, |_| {
                Ok::<_, TrapError>(())
            })
            .unwrap();
        let successor = running.binding;
        let successor_token = successor.token();

        assert_ne!(predecessor.thread, successor.thread);
        assert!(!kick.deliver_exact(old_token));
        assert!(kick.deliver_exact(successor_token));
        assert_eq!(kick.tokens.lock().as_slice(), &[successor_token]);
        scheduler.settle_exited(running).unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }

    #[test]
    fn vfork_exec_release_follows_exact_scheduler_retarget() {
        let (kernel, parent) = bootstrap(11_075);
        let published = kernel
            .reserve_fork(
                &parent,
                ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM)
                    .expect("vfork plan"),
                "scheduler vfork exec".to_owned(),
                None,
            )
            .expect("reserve vfork")
            .prepare_reference(ThreadId::synthetic_for_tests(21_075))
            .expect("prepare vfork")
            .commit()
            .expect("publish vfork");
        let (first, wait) = published.into_parts().expect("start vfork child");
        let wait = wait.expect("vfork parent wait");
        publish(&first, 75);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler.register_executor(kick).unwrap();
        scheduler.make_runnable(first.thread().key()).unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let prepared = kernel
            .prepare_exec_with_registry_id(
                &first,
                ThreadId::synthetic_for_tests(31_075),
                kernel.issue_exec_mm().unwrap(),
                None,
            )
            .unwrap();
        let old_lease = running.take_lease();
        first.thread().exit_from_executor(old_lease).unwrap();
        let committed = kernel.commit_exec_transition(prepared, None).unwrap();
        let replacement = committed.context().retain_exact();
        let replacement_mm = replacement.shared().mm().id();
        let committed = committed
            .attach_successor_asid_generation(replacement_mm, replacement_mm.raw())
            .unwrap();
        assert_eq!(
            wait.released_reason(),
            None,
            "Kernel exec publication is not the HVPatch successor publication"
        );
        replacement
            .thread()
            .publish_initial_task_state(task_state(&replacement, 76))
            .unwrap();
        let replacement_lease = replacement
            .thread()
            .claim_runnable(registration.id())
            .unwrap();

        scheduler
            .retarget_running_exec(&mut running, committed, replacement_lease, |_| {
                Ok::<_, TrapError>(())
            })
            .unwrap();

        assert_eq!(
            wait.released_reason(),
            Some(crate::kernel::VforkReleaseReason::Exec)
        );
        scheduler.settle_exited(running).unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }

    #[test]
    fn exec_retarget_rejects_lease_asid_identity_not_minted_by_transition() {
        let (kernel, parent) = bootstrap(11_076);
        let published = kernel
            .reserve_fork(
                &parent,
                ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM)
                    .expect("vfork plan"),
                "scheduler wrong-ASID vfork exec".to_owned(),
                None,
            )
            .expect("reserve vfork")
            .prepare_reference(ThreadId::synthetic_for_tests(21_076))
            .expect("prepare vfork")
            .commit()
            .expect("publish vfork");
        let (first, wait) = published.into_parts().expect("start vfork child");
        let wait = wait.expect("vfork parent wait");
        publish(&first, 75);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler.register_executor(kick).unwrap();
        scheduler.make_runnable(first.thread().key()).unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let prepared = kernel
            .prepare_exec_with_registry_id(
                &first,
                ThreadId::synthetic_for_tests(21_075),
                kernel.issue_exec_mm().unwrap(),
                None,
            )
            .unwrap();
        let old_lease = running.take_lease();
        first.thread().exit_from_executor(old_lease).unwrap();
        let committed = kernel.commit_exec_transition(prepared, None).unwrap();
        let replacement = committed.context().retain_exact();
        let replacement_mm = replacement.shared().mm().id();
        let wrong_asid = replacement_mm.raw().checked_add(1).unwrap();
        let committed = committed
            .attach_successor_asid_generation(replacement_mm, wrong_asid)
            .unwrap();
        replacement
            .thread()
            .publish_initial_task_state(task_state(&replacement, 76))
            .unwrap();
        let replacement_lease = replacement
            .thread()
            .claim_runnable(registration.id())
            .unwrap();

        assert!(
            scheduler
                .retarget_running_exec(&mut running, committed, replacement_lease, |_| {
                    Ok::<_, TrapError>(())
                },)
                .is_err(),
            "replacement lease MM/ASID/CPU identity must match the Kernel token"
        );
        assert!(matches!(
            replacement.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
        assert_eq!(
            wait.released_reason(),
            None,
            "failed retarget must leave the vfork parent blocked"
        );
        kernel
            .exit_task(
                first.task().key().id,
                crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("exit exact committed child");
        assert_eq!(
            wait.released_reason(),
            Some(crate::kernel::VforkReleaseReason::Exit)
        );
        scheduler.unregister_executor(&registration).unwrap();
    }

    #[test]
    fn executor_rebind_between_directory_validation_and_delivery_never_interrupts_successor() {
        let (kernel, context) = bootstrap(12_117);
        publish(&context, 22);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let entered = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        let kicks = Arc::new(BarrierKick {
            entered: Arc::clone(&entered),
            resume: Arc::clone(&resume),
            binding: parking_lot::Mutex::new(None),
            tokens: parking_lot::Mutex::new(Vec::new()),
        });
        let executor = scheduler.register_executor(kicks.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let first = scheduler.take(&executor).unwrap();
        let delayed = scheduler.decide_wake(context.thread().key()).unwrap();
        let delivery_scheduler = Arc::clone(&scheduler);
        let delivery = thread::spawn(move || delivery_scheduler.deliver_wake(delayed));

        entered.wait();
        scheduler.settle_runnable(first).unwrap();
        let successor = scheduler.take(&executor).unwrap();
        resume.wait();
        assert_eq!(delivery.join().unwrap().unwrap(), WakeDisposition::Pending);
        assert!(kicks.tokens.lock().is_empty());
        scheduler.settle_exited(successor).unwrap();
    }

    #[test]
    fn take_discards_stale_rows_and_claims_only_the_exact_current_generation() {
        let (kernel, context) = bootstrap(12_108);
        publish(&context, 10);
        let scheduler = Scheduler::new(kernel);
        scheduler.make_runnable(context.thread().key()).unwrap();

        let bypass = context
            .thread()
            .claim_runnable(crate::kernel::objects::ExecutorId::synthetic_for_tests(99))
            .unwrap();
        context.thread().yield_from_executor(bypass).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let claimed = scheduler.take(&executor).unwrap();

        assert_eq!(claimed.generation().raw(), 2);
        assert_eq!(scheduler.queued_len(), 0);
        scheduler.settle_exited(claimed).unwrap();
    }

    #[test]
    fn blocked_state_has_no_executor_binding() {
        let (kernel, context) = bootstrap(12_109);
        publish(&context, 11);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();

        assert!(
            scheduler
                .binding_for_thread(context.thread().key())
                .is_none()
        );
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Blocked { .. }
        ));
    }

    #[test]
    fn generic_wake_racing_vfork_settlement_cannot_resume_parent() {
        let (kernel, parent) = bootstrap(12_122);
        publish(&parent, 30);
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
        let wait_service = CarrierWaitService::new(Arc::clone(&scheduler));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(parent.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();

        let published = kernel
            .reserve_fork(
                &parent,
                ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM)
                    .expect("vfork plan"),
                "scheduler vfork wake race".to_owned(),
                None,
            )
            .expect("reserve vfork")
            .prepare_reference(ThreadId::synthetic_for_tests(22_122))
            .expect("prepare vfork")
            .commit()
            .expect("publish vfork");
        let (child, wait) = published.into_parts().expect("start vfork child");
        let current = parent
            .task_binding()
            .capture(parent.thread().key().tid)
            .expect("recapture vfork parent");
        let continuation = BlockedContinuation::from_vfork_parent(
            ContinuationCapture::from_lease(
                &current,
                running.lease(),
                SyscallRequest::new(220, SyscallArgs([0; 6])),
                RestartClass::RestartSyscall,
            )
            .expect("capture running vfork parent"),
            child.task().key(),
            wait.expect("vfork parent wait"),
        )
        .expect("vfork continuation");
        let mut registration = wait_service.prepare_registration(&continuation);
        wait_service
            .enroll(&mut registration)
            .expect("enroll vfork continuation");

        scheduler
            .wake(parent.thread().key())
            .expect("generic wake races vfork switch-out");
        scheduler
            .settle_blocked_continuation(running, continuation, registration)
            .expect("settle vfork parent");

        assert!(
            matches!(
                parent.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ),
            "generic wake_pending must not resume a vfork parent before exact child release",
        );
        assert_eq!(scheduler.queued_len(), 0);

        assert_eq!(
            scheduler
                .wake(parent.thread().key())
                .expect("generic wake of blocked vfork parent"),
            WakeDisposition::Pending,
        );
        assert!(matches!(
            parent.thread().execution_state(),
            ThreadExecutionState::Blocked { .. }
        ));
        assert_eq!(scheduler.queued_len(), 0);

        kernel
            .exit_task(
                child.task().key().id,
                crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .expect("publish exact vfork child release");
        assert!(matches!(
            parent.thread().execution_state(),
            ThreadExecutionState::Runnable { .. }
        ));
        assert_eq!(scheduler.queued_len(), 1);
        let released = scheduler
            .take(&executor)
            .expect("take released vfork parent");
        assert_eq!(
            released
                .lease()
                .blocked_continuation()
                .expect("released vfork continuation")
                .ready_event()
                .expect("exact release event"),
            crate::kernel::continuation::ContinuationEvent::Ready,
        );
        scheduler.settle_exited(released).unwrap();
    }

    /// `ltp-pause01`: the previous child's `exit_group` posts SIGCHLD to the
    /// parent while the parent is switching out into a shared `FUTEX_WAIT`
    /// on the LTP checkpoint word. That generic scheduler wake is not a
    /// futex wake; publishing `Ready` for it returns 0 from `futex(2)` with
    /// no counted producer, so the next child's `FUTEX_WAKE` finds nobody
    /// and `tst_checkpoint_wake` spins to ETIMEDOUT.
    #[test]
    fn generic_wake_racing_shared_futex_settlement_cannot_fabricate_wake() {
        use carrick_guest_mem::{HostVa, SharedFutexLocation};

        let (kernel, waiter) = bootstrap(12_123);
        publish(&waiter, 31);
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
        let wait_service = CarrierWaitService::new(Arc::clone(&scheduler));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(waiter.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();

        let word = Box::new(std::sync::atomic::AtomicU32::new(0));
        let waiter_key = word.as_ptr() as usize;
        let current = waiter
            .task_binding()
            .capture(waiter.thread().key().tid)
            .expect("recapture futex waiter");
        let continuation = BlockedContinuation::from_dispatch_outcome(
            crate::dispatch::DispatchOutcome::SharedFutexWait {
                target: crate::dispatch::SharedFutexTarget::new(
                    SharedFutexLocation::Direct {
                        word: HostVa::new(waiter_key),
                        waiter_key,
                    },
                    waiter_key,
                ),
                generation: kernel.shared_futex().table().prepare_wait(
                    carrick_thread::platform_futex::carrier_shared_futex_key(
                        SharedFutexLocation::Direct {
                            word: HostVa::new(waiter_key),
                            waiter_key,
                        },
                    ),
                ),
                value: 0,
                timeout: None,
            },
            ContinuationCapture::from_lease(
                &current,
                running.lease(),
                SyscallRequest::new(98, SyscallArgs([0; 6])),
                RestartClass::RestartSyscall,
            )
            .expect("capture running futex waiter"),
        )
        .expect("shared futex continuation");
        let mut registration = wait_service.prepare_registration(&continuation);
        wait_service
            .enroll(&mut registration)
            .expect("enroll shared futex continuation");

        scheduler
            .wake(waiter.thread().key())
            .expect("generic wake races futex switch-out");
        scheduler
            .settle_blocked_continuation(running, continuation, registration)
            .expect("settle futex waiter");

        assert!(
            matches!(
                waiter.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ),
            "generic wake_pending must not fabricate a futex wake",
        );
        assert_eq!(scheduler.queued_len(), 0);

        assert_eq!(
            scheduler
                .wake(waiter.thread().key())
                .expect("generic wake of blocked futex waiter"),
            WakeDisposition::Pending,
        );
        assert!(matches!(
            waiter.thread().execution_state(),
            ThreadExecutionState::Blocked { .. }
        ));
        assert_eq!(scheduler.queued_len(), 0);

        assert_eq!(
            kernel.shared_futex().table().wake(
                carrick_thread::platform_futex::carrier_shared_futex_key(
                    SharedFutexLocation::Direct {
                        word: HostVa::new(waiter_key),
                        waiter_key,
                    },
                ),
                1,
            ),
            1,
            "the exact futex wake must still find the parked waiter",
        );
        assert!(matches!(
            waiter.thread().execution_state(),
            ThreadExecutionState::Runnable { .. }
        ));
        assert_eq!(scheduler.queued_len(), 1);
        let released = scheduler.take(&executor).expect("take woken futex waiter");
        assert_eq!(
            released
                .lease()
                .blocked_continuation()
                .expect("woken futex continuation")
                .ready_event()
                .expect("exact futex wake event"),
            crate::kernel::continuation::ContinuationEvent::Ready,
        );
        scheduler.settle_exited(released).unwrap();
        drop(word);
    }

    /// The wake chain, as an invariant: a burst of rows placed on ONE guest
    /// CPU while every other CPU sits parked must end with every executor
    /// running a row and nothing queued.
    ///
    /// Round 1 nudged at most one idle CPU per `enqueue`, and only when the
    /// target had no parked waiter. A nudged executor that took a DIFFERENT
    /// row consumed the wake, and the row it left behind then waited beside
    /// parked executors until an unrelated event moved the queue. Go's answer
    /// is `wakep` plus the spinning-`M` handoff: an executor woken to scan
    /// that finds work nudges the next idle CPU before it runs.
    #[test]
    fn a_burst_onto_one_cpu_wakes_every_parked_executor_through_the_chain() {
        use std::sync::mpsc;
        use std::time::Instant;

        const CPUS: usize = 4;
        const BOUND: Duration = Duration::from_secs(20);

        struct ParkObserver(mpsc::Sender<GuestCpuId>);
        impl crate::observe::KernelAuditor for ParkObserver {
            fn executor_parked(
                &self,
                _executor: crate::kernel::objects::ExecutorId,
                cpu: GuestCpuId,
                _task: Option<crate::kernel::objects::TaskKey>,
            ) -> crate::observe::AuditVerdict {
                let _ = self.0.send(cpu);
                crate::observe::AuditVerdict::Continue
            }
        }
        let (kernel, root) = bootstrap(12_400);
        // This fixture owns four guest CPUs regardless of the host topology.
        // Children inherit this mask, so every bound executor can steal a row.
        root.thread().set_affinity(CpuAffinity::all(CPUS));
        let (parked_tx, parked_rx) = mpsc::channel();
        kernel.set_auditors(Arc::new(crate::observe::AuditorChain::new(vec![Arc::new(
            ParkObserver(parked_tx),
        )])));
        publish(&root, 40);
        let children: Vec<KernelContext> = (0..CPUS)
            .map(|index| {
                let child = process_child(
                    &kernel,
                    &root,
                    22_400 + index as i32,
                    "scheduler chain child",
                );
                publish(&child, 41 + index as u64);
                child
            })
            .collect();
        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(PinToCpuZero(CPUS)),
        ));
        let root_authority = scheduler
            .admit_root(
                root.thread().key(),
                root.thread().execution_state().generation().unwrap(),
            )
            .unwrap();

        // One `M` per `P`. Each takes exactly ONE row and then HOLDS it, so a
        // row can only start on an executor the chain actually woke — no
        // executor is available to pick up a second row.
        let (taken_tx, taken_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let mut releases = Vec::new();
        let mut workers = Vec::new();
        for index in 0..CPUS {
            let scheduler = Arc::clone(&scheduler);
            let taken = taken_tx.clone();
            let done = done_tx.clone();
            let (release_tx, release_rx) = mpsc::channel();
            releases.push(release_tx);
            workers.push(thread::spawn(move || {
                let executor = scheduler
                    .register_executor_bound(
                        Arc::new(RecordingKick::default()),
                        Some(GuestCpuId::new(index as u32)),
                        false,
                    )
                    .unwrap();
                let running = scheduler
                    .take(&executor)
                    .expect("every executor is reached by the wake chain");
                taken.send(index).unwrap();
                release_rx.recv_timeout(BOUND).expect("release claimed row");
                scheduler.settle_exited(running).unwrap();
                scheduler.unregister_executor(&executor).unwrap();
                done.send(()).unwrap();
            }));
        }
        let deadline = Instant::now() + BOUND;
        let mut parked_cpus = std::collections::BTreeSet::new();
        while parked_cpus.len() < CPUS {
            let cpu = parked_rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("every executor must park before the burst");
            parked_cpus.insert(cpu);
        }

        // The burst. Every row is FORCED onto guest CPU 0, so placement
        // cannot spread it and only the chain can start the other three.
        let _authorities: Vec<super::SubmissionAuthority> = children
            .iter()
            .map(|child| {
                let authority = root_authority
                    .admit_descendant(
                        child.thread().key(),
                        child.thread().execution_state().generation().unwrap(),
                    )
                    .unwrap();
                // Activation IS publication: an admitted key's row is
                // deferred until its submission publishes, so the burst has to
                // arrive the way the shipped path makes rows claimable.
                authority
                    .publish(&scheduler, Arc::clone(child.thread()))
                    .unwrap();
                authority
            })
            .collect();

        let deadline = Instant::now() + BOUND;
        for taken in 0..CPUS {
            assert!(
                taken_rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .is_ok(),
                "the wake chain stalled: {taken} of {CPUS} rows started, {} still queued, {} executors parked",
                scheduler.queued_len(),
                scheduler.waiter_count(),
            );
        }

        // The invariant: nothing runnable is left beside a parked executor.
        assert_eq!(scheduler.queued_len(), 0, "a row outlived the chain");
        assert_eq!(
            scheduler.waiter_count(),
            0,
            "an executor parked while a row was runnable",
        );
        for index in 0..CPUS {
            assert_eq!(
                scheduler.queue.inner.cpus[index].idle_executors(),
                0,
                "cpu#{index} kept a phantom idle announcement",
            );
        }

        for release in releases {
            release.send(()).unwrap();
        }
        let deadline = Instant::now() + BOUND;
        for _ in 0..CPUS {
            done_rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("worker must settle and unregister");
        }
        for worker in workers {
            worker.join().unwrap();
        }
    }

    /// The counted announcement is exact across a claim: an executor that
    /// takes a row leaves no idle credit behind, and one that parks is
    /// counted once — the placement policy reads this as "a free executor
    /// lives here".
    #[test]
    fn an_idle_announcement_is_counted_per_executor_not_per_cpu() {
        let (kernel, root) = bootstrap(12_450);
        publish(&root, 50);
        let child = process_child(&kernel, &root, 22_450, "scheduler idle-count child");
        publish(&child, 51);
        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(PinToCpuZero(2)),
        ));
        let cpu0 = Arc::clone(&scheduler.queue.inner.cpus[0]);
        // Two `M`s share guest CPU 0, which is what a bool could not express.
        let ready = Arc::new(Barrier::new(3));
        let hold = Arc::new(Barrier::new(2));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let scheduler = Arc::clone(&scheduler);
            let ready = Arc::clone(&ready);
            let hold = Arc::clone(&hold);
            workers.push(thread::spawn(move || {
                let executor = scheduler
                    .register_executor_bound(
                        Arc::new(RecordingKick::default()),
                        Some(GuestCpuId::new(0)),
                        false,
                    )
                    .unwrap();
                ready.wait();
                match scheduler.take(&executor) {
                    Ok(running) => {
                        hold.wait();
                        scheduler.settle_exited(running).unwrap();
                    }
                    Err(RunQueueError::Closed) => {}
                    Err(error) => panic!("unexpected take error: {error:?}"),
                }
                scheduler.unregister_executor(&executor).unwrap();
            }));
        }
        ready.wait();
        while scheduler.waiter_count() != 2 {
            thread::yield_now();
        }
        assert_eq!(
            cpu0.idle_executors(),
            2,
            "both `M`s bound to cpu#0 must be counted idle, not collapsed to one flag",
        );

        let root_authority = scheduler
            .admit_root(
                root.thread().key(),
                root.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        let authority = root_authority
            .admit_descendant(
                child.thread().key(),
                child.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        // Activation IS publication: an admitted key's row is deferred until
        // its submission publishes, so the row arrives the shipped way.
        authority
            .publish(&scheduler, Arc::clone(child.thread()))
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while cpu0.idle_executors() != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "one `M` took the row, so cpu#0 must be left with exactly one idle executor (saw {})",
                cpu0.idle_executors(),
            );
            thread::yield_now();
        }
        hold.wait();
        // Both authorities must go before the close: `drain_ready` counts
        // them, so a live authority keeps the queue Closing forever and the
        // second `M` never observes the close.
        drop(authority);
        drop(root_authority);
        scheduler.close();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(cpu0.idle_executors(), 0);
    }

    #[test]
    fn close_wakes_all_waiters_rejects_new_roots_and_drains_recursive_publication() {
        let (kernel, root) = bootstrap(12_110);
        let child = process_child(&kernel, &root, 22_110, "scheduler child");
        let grandchild = process_child(&kernel, &child, 22_111, "scheduler grandchild");
        publish(&root, 12);
        publish(&child, 13);
        publish(&grandchild, 14);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let root_generation = root.thread().execution_state().generation().unwrap();
        let root_authority = scheduler
            .admit_root(root.thread().key(), root_generation)
            .unwrap();
        let claimed = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(3));
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let scheduler = Arc::clone(&scheduler);
            let claimed = Arc::clone(&claimed);
            let closed = Arc::clone(&closed);
            let barrier = Arc::clone(&barrier);
            waiters.push(thread::spawn(move || {
                let executor = scheduler
                    .register_executor(Arc::new(RecordingKick::default()))
                    .unwrap();
                barrier.wait();
                loop {
                    match scheduler.take(&executor) {
                        Ok(running) => {
                            claimed.fetch_add(1, Ordering::SeqCst);
                            scheduler.settle_exited(running).unwrap();
                        }
                        Err(RunQueueError::Closed) => {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        Err(error) => panic!("unexpected take error: {error:?}"),
                    }
                }
            }));
        }
        barrier.wait();
        while scheduler.waiter_count() != 2 {
            thread::yield_now();
        }

        let observation_gate = Arc::new(Barrier::new(3));
        scheduler.install_close_observation_gate(Arc::clone(&observation_gate));
        scheduler.close();
        let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
        let close_scheduler = Arc::clone(&scheduler);
        let close_wait = thread::spawn(move || {
            close_scheduler.wait_closed();
            closed_tx.send(()).unwrap();
        });
        assert!(scheduler.make_runnable(child.thread().key()).is_err());
        assert!(
            scheduler
                .admit_root(
                    child.thread().key(),
                    child.thread().execution_state().generation().unwrap()
                )
                .is_err()
        );
        let child_authority = root_authority
            .admit_descendant(
                child.thread().key(),
                child.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        let grandchild_authority = child_authority
            .admit_descendant(
                grandchild.thread().key(),
                grandchild.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        child_authority
            .publish(&scheduler, Arc::clone(child.thread()))
            .unwrap();
        grandchild_authority
            .publish(&scheduler, Arc::clone(grandchild.thread()))
            .unwrap();
        drop(grandchild_authority);
        drop(child_authority);
        drop(root_authority);
        assert!(matches!(
            closed_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        observation_gate.wait();
        closed_rx.recv().unwrap();
        close_wait.join().unwrap();
        for waiter in waiters {
            waiter.join().unwrap();
        }

        assert_eq!(claimed.load(Ordering::SeqCst), 2);
        assert_eq!(closed.load(Ordering::SeqCst), 2);
        assert_eq!(scheduler.closed_waiter_observations(), 2);
    }

    #[test]
    fn a_wake_for_an_admitted_unpublished_key_is_durable_but_not_claimable() {
        // The run queue is the single authority for claimability. An admitted
        // submission has no resolvable binding until it publishes, so a wake
        // in that window owns the edge (it must not be lost, and a second
        // wake must coalesce onto it) without ever handing an executor a row
        // it can only fail.
        let (kernel, context) = bootstrap(12_130);
        publish(&context, 30);
        let generation = context.thread().execution_state().generation().unwrap();
        let scheduler = Scheduler::new(kernel);
        let authority = scheduler
            .admit_root(context.thread().key(), generation)
            .unwrap();

        assert_eq!(
            scheduler.make_runnable(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        assert_eq!(scheduler.queued_len(), 0, "held, not claimable");
        assert_eq!(
            scheduler.wake(context.thread().key()).unwrap(),
            WakeDisposition::Coalesced,
            "a held row still owns the exact key"
        );
        assert_eq!(scheduler.queued_len(), 0);

        // Publication is the transition that releases it, exactly once.
        authority
            .publish(&scheduler, Arc::clone(context.thread()))
            .unwrap();
        assert_eq!(scheduler.queued_len(), 1);
        authority
            .publish(&scheduler, Arc::clone(context.thread()))
            .unwrap();
        assert_eq!(scheduler.queued_len(), 1);
    }

    #[test]
    fn releasing_an_unpublished_authority_drops_the_row_it_was_holding() {
        // An admitted submission that dies before activating takes its held
        // row with it: nothing is left queued under a key no binding can
        // resolve, and the queue can still drain to closed.
        let (kernel, context) = bootstrap(12_131);
        publish(&context, 31);
        let generation = context.thread().execution_state().generation().unwrap();
        let scheduler = Scheduler::new(kernel);
        let authority = scheduler
            .admit_root(context.thread().key(), generation)
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        assert_eq!(scheduler.queued_len(), 0);

        drop(authority);
        // The held row went with it: the exact key is unqueued (a fresh wake
        // reports `Queued`, not `Coalesced`) and, with the ADMISSION gate
        // gone, that wake is claimable immediately. This fixture admits
        // directly, so it carries no pre-publication reservation; the
        // production shape -- where the thread was published to the Kernel
        // through `publish_initial_task_state_gated` and the reservation
        // outlives the authority -- is covered by
        // `a_dropped_dormant_submission_leaves_no_claimable_row_for_its_generation`.
        assert_eq!(
            scheduler.make_runnable(context.thread().key()).unwrap(),
            WakeDisposition::Queued
        );
        assert_eq!(scheduler.queued_len(), 1);

        // And the queue still drains once that row is settled.
        scheduler
            .fail_runnable_exact(
                context.thread().key(),
                generation,
                crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
            )
            .unwrap();
        assert_eq!(scheduler.queued_len(), 0);
        scheduler.close();
        scheduler.wait_closed();
    }

    #[test]
    fn exited_grant_cannot_authorize_a_descendant_during_close() {
        let (kernel, root) = bootstrap(12_118);
        let child = process_child(&kernel, &root, 22_118, "exited grant child");
        publish(&root, 23);
        publish(&child, 24);
        let scheduler = Scheduler::new(kernel);
        let authority = scheduler
            .admit_root(
                root.thread().key(),
                root.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        // Publish before waking: an admitted submission's row is not
        // claimable until its authority publishes, which is the order every
        // production path takes (`prepare_submission` then `activate`).
        authority
            .publish(&scheduler, Arc::clone(root.thread()))
            .unwrap();
        scheduler.make_runnable(root.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(running).unwrap();
        scheduler.close();

        assert!(
            authority
                .admit_descendant(
                    child.thread().key(),
                    child.thread().execution_state().generation().unwrap(),
                )
                .is_err()
        );
        drop(authority);
        scheduler.wait_closed();
    }

    #[test]
    fn authority_rollover_rejects_stale_or_wrong_successor_without_loss_or_duplication() {
        let (kernel, context) = bootstrap(12_119);
        let wrong = sibling(&kernel, &context, 22_119);
        publish(&context, 23);
        let generation = context
            .thread()
            .execution_state()
            .generation()
            .expect("published root generation");
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let authority = scheduler
            .admit_root(context.thread().key(), generation)
            .unwrap();
        authority
            .publish(&scheduler, Arc::clone(context.thread()))
            .unwrap();
        assert_eq!(scheduler.queue.active_authority_count(), 1);
        let running = scheduler.take(&executor).unwrap();
        scheduler.settle_runnable(running).unwrap();
        let successor = context
            .thread()
            .execution_state()
            .generation()
            .expect("runnable successor generation");

        let authority = match authority.rollover_exact(
            &scheduler,
            context.thread().key(),
            successor,
            context.thread().key(),
            successor,
        ) {
            Err((RunQueueError::AuthorityMismatch, authority)) => authority,
            other => panic!("stale predecessor rollover must reject: {other:?}"),
        };
        assert_eq!(scheduler.queue.active_authority_count(), 1);
        let authority = match authority.rollover_exact(
            &scheduler,
            context.thread().key(),
            generation,
            wrong.thread().key(),
            successor,
        ) {
            Err((RunQueueError::AuthorityMismatch, authority)) => authority,
            other => panic!("wrong-thread rollover must reject: {other:?}"),
        };
        assert_eq!(scheduler.queue.active_authority_count(), 1);
        let authority = match authority.rollover_exact(
            &scheduler,
            context.thread().key(),
            generation,
            context.thread().key(),
            generation,
        ) {
            Err((RunQueueError::AuthorityMismatch, authority)) => authority,
            other => panic!("wrong successor generation must reject: {other:?}"),
        };
        assert_eq!(scheduler.queue.active_authority_count(), 1);
        let authority = authority
            .rollover_exact(
                &scheduler,
                context.thread().key(),
                generation,
                context.thread().key(),
                successor,
            )
            .expect("exact successor rollover");
        assert_eq!(authority.thread_key(), context.thread().key());
        assert_eq!(authority.generation(), successor);
        assert_eq!(scheduler.queue.active_authority_count(), 1);
        drop(authority);
        assert_eq!(scheduler.queue.active_authority_count(), 0);

        let successor_running = scheduler.take(&executor).unwrap();
        scheduler.settle_exited(successor_running).unwrap();
        scheduler.close();
        scheduler.wait_closed();
    }

    #[test]
    fn live_unrelated_process_cannot_be_admitted_as_a_descendant() {
        let (kernel, root) = bootstrap(12_119);
        let grant = process_child(&kernel, &root, 22_119, "grant child");
        let unrelated = process_child(&kernel, &root, 22_120, "unrelated child");
        publish(&root, 25);
        publish(&grant, 26);
        publish(&unrelated, 27);
        let scheduler = Scheduler::new(kernel);
        let authority = scheduler
            .admit_root(
                grant.thread().key(),
                grant.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        scheduler.close();

        assert!(
            authority
                .admit_descendant(
                    unrelated.thread().key(),
                    unrelated.thread().execution_state().generation().unwrap(),
                )
                .is_err()
        );
        drop(authority);
        scheduler.wait_closed();
    }

    #[test]
    fn proc_state_helper_renders_runnable_and_running_as_r_and_blocked_as_s() {
        let (kernel, context) = bootstrap(12_111);
        publish(&context, 14);
        let scheduler = Scheduler::new(kernel);
        assert_eq!(context.thread().linux_run_state(), Some('R'));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        assert_eq!(context.thread().linux_run_state(), Some('R'));
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        assert_eq!(context.thread().linux_run_state(), Some('S'));
    }

    #[test]
    fn lone_task_thousands_of_syscalls_never_arm_resched_or_snapshot() {
        let (kernel, context) = bootstrap(12_112);
        publish(&context, 15);
        let scheduler = Scheduler::new(kernel);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        for _ in 0..10_000 {
            scheduler.note_syscall_boundary(&running);
        }

        assert!(!scheduler.need_resched());
        assert_eq!(scheduler.snapshot_count(), 0);
        scheduler.settle_exited(running).unwrap();
    }

    #[test]
    fn one_executor_preempts_two_compute_generations_and_signal_wake_is_prompt() {
        let (kernel, first) = bootstrap(12_113);
        let second = sibling(&kernel, &first, 22_113);
        publish(&first, 16);
        publish(&second, 17);
        let scheduler = Scheduler::new(kernel);
        let kicks = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kicks.clone()).unwrap();
        scheduler.make_runnable(first.thread().key()).unwrap();
        scheduler.make_runnable(second.thread().key()).unwrap();
        let mut progress = BTreeMap::new();

        for _ in 0..8 {
            let running = scheduler.take(&executor).unwrap();
            *progress.entry(running.thread_key()).or_insert(0_u32) += 1;
            assert!(scheduler.need_resched());
            if progress.values().sum::<u32>() == 1 {
                std::thread::sleep(std::time::Duration::from_millis(5));
                assert_eq!(scheduler.request_preemption(), 1);
                assert_eq!(kicks.tokens.lock().as_slice(), &[running.binding.token()]);
            }
            scheduler.settle_runnable(running).unwrap();
        }
        assert!(progress[&first.thread().key()] > 0);
        assert!(progress[&second.thread().key()] > 0);
        assert!(scheduler.snapshot_count() >= 8);

        let running = scheduler.take(&executor).unwrap();
        let running_key = running.thread_key();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        assert_eq!(
            scheduler.wake(running_key).unwrap(),
            WakeDisposition::Queued
        );
        assert!(scheduler.queued_len() >= 2);
    }

    #[test]
    fn unregister_clears_live_binding_and_preemption_authority() {
        let (kernel, context) = bootstrap(12_121);
        publish(&context, 29);
        let scheduler = Scheduler::new(kernel);
        for _ in 0..256 {
            let executor = scheduler
                .register_executor(Arc::new(RecordingKick::default()))
                .unwrap();
            let generation = context.thread().execution_state().generation().unwrap();
            scheduler
                .executors
                .bind(
                    &executor,
                    ExecutorBinding {
                        executor: executor.id(),
                        executor_epoch: 1,
                        thread: context.thread().key(),
                        generation,
                    },
                )
                .unwrap();
            assert!(scheduler.executors.has_running());
            scheduler.unregister_executor(&executor).unwrap();
            assert!(!scheduler.executors.has_running());
            assert_eq!(scheduler.request_preemption(), 0);
            assert_eq!(scheduler.registered_executor_count(), 0);
        }
    }

    #[test]
    fn queue_key_static_shape_contains_only_thread_key_and_execution_generation() {
        fn exact_shape(key: QueueKey) -> (crate::kernel::ThreadKey, u64) {
            let QueueKey { thread, generation } = key;
            (thread, generation.raw())
        }

        let (kernel, context) = bootstrap(12_114);
        publish(&context, 18);
        let generation = context.thread().execution_state().generation().unwrap();
        assert_eq!(
            exact_shape(QueueKey {
                thread: context.thread().key(),
                generation,
            }),
            (context.thread().key(), 1)
        );
        drop(kernel);
    }

    #[test]
    fn stale_or_mismatched_row_records_discard_receipt() {
        let (kernel, context) = bootstrap(12_115);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        publish(&context, 19);
        let generation = context.thread().execution_state().generation().unwrap();
        let key = QueueKey {
            thread: context.thread().key(),
            generation,
        };

        type DiscardRecord = (
            crate::kernel::objects::ExecutorId,
            crate::kernel::objects::ThreadKey,
            crate::kernel::objects::ExecutionGeneration,
            String,
            String,
        );
        struct TestDiscardRecorder(parking_lot::Mutex<Vec<DiscardRecord>>);
        impl super::DiscardRecorder for TestDiscardRecorder {
            fn record_discard(
                &self,
                executor: crate::kernel::objects::ExecutorId,
                thread: crate::kernel::objects::ThreadKey,
                row_generation: crate::kernel::objects::ExecutionGeneration,
                observed_state: String,
                reason: String,
            ) {
                self.0
                    .lock()
                    .push((executor, thread, row_generation, observed_state, reason));
            }
        }

        let recorder = Arc::new(TestDiscardRecorder(parking_lot::Mutex::new(Vec::new())));
        scheduler
            .install_discard_recorder(Arc::clone(&recorder) as Arc<dyn super::DiscardRecorder>);

        // Enqueue row
        scheduler
            .enqueue_exact(Arc::clone(context.thread()), key, false)
            .unwrap();
        // Transition thread to blocked (so generation/state in row becomes stale)
        let lease = context
            .thread()
            .claim_runnable(crate::kernel::objects::ExecutorId::from_scheduler(1))
            .unwrap();
        context
            .thread()
            .scheduler_park_from_executor(lease, BlockedReason::HostWait)
            .unwrap();

        // Register executor
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler.register_executor(kick).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let sched_clone = Arc::new(scheduler);
        let exec_clone = executor.clone();
        let s = Arc::clone(&sched_clone);
        let thread = std::thread::spawn(move || {
            let res = s.take(&exec_clone);
            tx.send(res.is_ok()).unwrap();
        });

        // Wait briefly for take to process stale row and block waiting on queue
        std::thread::sleep(std::time::Duration::from_millis(50));
        let discards = recorder.0.lock().clone();
        assert_eq!(discards.len(), 1);
        assert_eq!(discards[0].1, context.thread().key());
        assert_eq!(discards[0].2, generation);
        assert_eq!(discards[0].4, "stale_row_generation_or_state_mismatch");

        // Now wake thread so take can finish
        sched_clone.wake(context.thread().key()).unwrap();
        assert!(rx.recv().unwrap());
        thread.join().unwrap();
    }
    // ---- Guest CPUs (design phase 2) --------------------------------------
    //
    // These exercise the `P` layer directly rather than through the pool, so a
    // CPU count is fixed by the policy instead of inherited from the host.

    fn scheduler_with_cpus(kernel: Arc<Kernel>, cpus: usize) -> Arc<Scheduler> {
        Arc::new(Scheduler::new_with_policy(
            kernel,
            Arc::new(GuestCpuPolicy::new(cpus)),
        ))
    }

    /// Contract `kernel.executor.empty-host-steal`: a zone-held runnable row
    /// cannot be stolen from a host CPU queue. Repeated empty handoffs must
    /// visit no CPU queues, independent of the guest CPU count.
    #[test]
    fn zone_only_steal_has_zero_host_cpu_scan_visits() {
        for cpus in [1, 8, 32] {
            let (kernel, root) = bootstrap(20_000 + cpus as i32);
            publish(&root, 20_000 + cpus as u64);
            let scheduler = scheduler_with_cpus(kernel, cpus);
            let inner = &scheduler.queue.inner;
            let key = QueueKey {
                thread: root.thread().key(),
                generation: root.thread().execution_state().generation().unwrap(),
            };
            {
                let mut shard = inner.shard(key).lock();
                shard.queued.insert(key);
                shard.zone_held.insert(
                    key,
                    inner.retain_queued_row(super::QueueRow {
                        key,
                        thread: Arc::clone(root.thread()),
                        closing_authorized: false,
                    }),
                );
            }
            for _ in 0..16 {
                assert!(inner.try_steal(GuestCpuId::new(0)).is_none());
            }
            assert_eq!(
                inner.steal_scan_visits.load(Ordering::Relaxed),
                0,
                "{cpus} guest CPUs: a zone-only handoff scanned host queues"
            );
        }
    }

    /// Contract: every runnable zone row has an owner. An executor adopting a
    /// STALE zone record of a thread (its handback no longer prepares: the
    /// thread moved on to a host wait) opens an adoption window keyed by
    /// thread; the thread's host continuation becoming ready inside that
    /// window publishes its row, which placement hands to the adopter
    /// instead of an EL1 run queue. The adopter must claim that row. Before
    /// the fix the window only suppressed placement and the adopter gave up
    /// (`lost_adoptions`), leaving the row held with no service record, no
    /// host queue entry and no owner: `el1_ipc_mixed_venue_roundtrips` run 9
    /// (reader Runnable, continuation Ready, queued_len=1, run_queue=[]).
    #[test]
    fn a_wake_inside_a_failed_zone_adoption_is_claimed_by_the_adopter() {
        let (kernel, root) = bootstrap(21_001);
        publish(&root, 21_001);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .expect("register executor");
        let inner = &scheduler.queue.inner;
        let thread = root.thread().key();
        let key = QueueKey {
            thread,
            generation: root.thread().execution_state().generation().unwrap(),
        };
        // The adopter opens its window; a stale record prepares no handback.
        inner.begin_zone_adoption(thread);
        // The racing wake: the host continuation's row is published.
        {
            let mut shard = inner.shard(key).lock();
            shard.queued.insert(key);
            shard.zone_held.insert(
                key,
                inner.retain_queued_row(super::QueueRow {
                    key,
                    thread: Arc::clone(root.thread()),
                    closing_authorized: false,
                }),
            );
        }
        inner.place_zone_row(root.thread(), key);
        // The wedge census names the row, its owner and its state.
        let summary = scheduler.scheduler_summary();
        assert_eq!(summary.host_queued, 0);
        let held = summary.zone_held.expect("uncontended census");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].generation, key.generation.raw());
        assert_eq!(held[0].owner, "adopter");
        assert!(
            held[0]
                .state
                .as_deref()
                .is_some_and(|s| s.starts_with("Runnable"))
        );
        // The adopter closes the window: the row is its to claim.
        let handed = inner.finish_zone_adoption(thread);
        let host_queued = inner.host_queued.load(Ordering::SeqCst);
        let held = inner.shard(key).lock().zone_held.contains_key(&key);
        assert!(
            handed == Some(key) || host_queued == 1,
            "a published row has no owner: handed={handed:?} host_queued={host_queued} \
             zone_held={held}"
        );
        let claimed = scheduler
            .take_zone(&executor, key.thread, key.generation)
            .expect("take zone row");
        assert!(claimed.is_some(), "the adopter claims the handed row");
        assert!(!inner.shard(key).lock().zone_held.contains_key(&key));
        // With no racing wake, the window hands nothing.
        inner.begin_zone_adoption(thread);
        assert_eq!(inner.finish_zone_adoption(thread), None);
    }

    /// One bound executor per guest CPU, so every CPU is online and placement
    /// is free to use all of them.
    fn bind_one_executor_per_cpu(
        scheduler: &Scheduler,
        cpus: usize,
    ) -> Vec<super::ExecutorRegistration> {
        (0..cpus)
            .map(|index| {
                let registration = scheduler
                    .register_executor(Arc::new(RecordingKick::default()))
                    .expect("register executor");
                assert_eq!(
                    registration.bound_cpu(),
                    Some(GuestCpuId::new(index as u32)),
                    "executors bind to guest CPUs round-robin",
                );
                registration
            })
            .collect()
    }

    fn occupied_cpus(scheduler: &Scheduler) -> Vec<GuestCpuId> {
        scheduler
            .guest_cpus()
            .iter()
            .filter(|cpu| cpu.queue_len() > 0)
            .map(|cpu| cpu.id())
            .collect()
    }

    #[test]
    fn a_wake_lands_on_exactly_one_guest_cpu() {
        let (kernel, root) = bootstrap(12_401);
        let sibling = sibling(&kernel, &root, 22_401);
        publish(&root, 41);
        publish(&sibling, 42);
        let scheduler = scheduler_with_cpus(kernel, 4);
        let _executors = bind_one_executor_per_cpu(&scheduler, 4);

        scheduler.make_runnable(root.thread().key()).unwrap();
        assert_eq!(occupied_cpus(&scheduler).len(), 1);
        assert_eq!(scheduler.queued_len(), 1);

        // A second runnable task goes to a DIFFERENT idle CPU: placement is
        // least-loaded once the first CPU is no longer empty.
        scheduler.make_runnable(sibling.thread().key()).unwrap();
        let occupied = occupied_cpus(&scheduler);
        assert_eq!(occupied.len(), 2, "two wakes, two distinct guest CPUs");
        assert_eq!(scheduler.queued_len(), 2);
        for cpu in scheduler.guest_cpus() {
            assert!(cpu.queue_len() <= 1);
        }
    }

    #[test]
    fn a_woken_task_returns_to_the_cpu_it_last_ran_on() {
        let (kernel, root) = bootstrap(12_402);
        publish(&root, 43);
        let scheduler = scheduler_with_cpus(kernel, 4);
        let executors = bind_one_executor_per_cpu(&scheduler, 4);
        let key = root.thread().key();

        scheduler.make_runnable(key).unwrap();
        let placed = occupied_cpus(&scheduler)[0];
        let running = scheduler.take(&executors[placed.as_usize()]).unwrap();
        assert_eq!(root.thread().last_cpu(), Some(placed));
        assert!(scheduler.binding_for_thread(key).is_some());
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        assert_eq!(scheduler.queued_len(), 0);
        assert_eq!(scheduler.binding_for_thread(key), None);

        scheduler.wake(key).unwrap();
        assert_eq!(
            occupied_cpus(&scheduler),
            vec![placed],
            "an idle last_cpu keeps the task's warm ASID and TLB",
        );
    }

    #[test]
    fn an_executor_serves_its_own_cpu_before_it_steals() {
        let (kernel, root) = bootstrap(12_403);
        let other = sibling(&kernel, &root, 22_403);
        publish(&root, 44);
        publish(&other, 45);
        let scheduler = scheduler_with_cpus(kernel, 2);
        let executors = bind_one_executor_per_cpu(&scheduler, 2);
        root.thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
        other
            .thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));

        scheduler.make_runnable(root.thread().key()).unwrap();
        scheduler.make_runnable(other.thread().key()).unwrap();
        assert_eq!(scheduler.guest_cpus()[0].queue_len(), 1);
        assert_eq!(scheduler.guest_cpus()[1].queue_len(), 1);

        // CPU 1's executor has local work, so it never reaches for CPU 0's.
        let running = scheduler.take(&executors[1]).unwrap();
        assert_eq!(running.thread_key(), other.thread().key());
        assert_eq!(scheduler.guest_cpus()[0].queue_len(), 1);
        scheduler.settle_exited(running).unwrap();

        // Now CPU 1 is empty and CPU 0 still holds a row, but that row is
        // pinned to CPU 0: an affinity mask of one CPU is not stealable.
        assert_eq!(scheduler.steal_probe(GuestCpuId::new(1)), None);
        assert_eq!(scheduler.guest_cpus()[0].queue_len(), 1);

        // Widen the mask and the same row becomes stealable, because CPU 0's
        // executor is busy with it and CPU 1 has nothing of its own.
        root.thread().set_affinity(CpuAffinity::all(2));
        assert_eq!(
            scheduler.steal_probe(GuestCpuId::new(1)),
            Some(root.thread().key()),
        );
    }

    #[test]
    fn an_affinity_mask_of_one_cpu_pins_every_placement() {
        let (kernel, root) = bootstrap(12_404);
        publish(&root, 46);
        let scheduler = scheduler_with_cpus(kernel, 4);
        let executors = bind_one_executor_per_cpu(&scheduler, 4);
        let pinned = GuestCpuId::new(3);
        root.thread().set_affinity(CpuAffinity::single(pinned));
        let key = root.thread().key();

        scheduler.make_runnable(key).unwrap();
        assert_eq!(occupied_cpus(&scheduler), vec![pinned]);

        // A yield requeues on the same P, still the pinned one.
        let running = scheduler.take(&executors[pinned.as_usize()]).unwrap();
        assert_eq!(root.thread().last_cpu(), Some(pinned));
        scheduler.settle_runnable(running).unwrap();
        assert_eq!(occupied_cpus(&scheduler), vec![pinned]);

        // And a block/wake round trip does not launder it onto another CPU.
        let running = scheduler.take(&executors[pinned.as_usize()]).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();
        scheduler.wake(key).unwrap();
        assert_eq!(occupied_cpus(&scheduler), vec![pinned]);
    }

    #[test]
    fn placement_never_targets_a_cpu_with_no_executor() {
        let (kernel, root) = bootstrap(12_405);
        let other = sibling(&kernel, &root, 22_405);
        publish(&root, 47);
        publish(&other, 48);
        let scheduler = scheduler_with_cpus(kernel, 4);
        // Only two of the four guest CPUs have an `M`.
        let _executors = bind_one_executor_per_cpu(&scheduler, 2);

        scheduler.make_runnable(root.thread().key()).unwrap();
        scheduler.make_runnable(other.thread().key()).unwrap();
        for cpu in scheduler.guest_cpus().iter().skip(2) {
            assert_eq!(
                cpu.queue_len(),
                0,
                "an offline CPU would strand the task until something stole it",
            );
        }
        assert_eq!(scheduler.queued_len(), 2);
    }

    #[test]
    fn a_cross_cpu_wake_in_the_pre_park_window_is_not_lost() {
        let (kernel, root) = bootstrap(12_406);
        publish(&root, 49);
        let scheduler = scheduler_with_cpus(kernel, 2);
        let executors = bind_one_executor_per_cpu(&scheduler, 2);
        let key = root.thread().key();

        // The row will be published on CPU 0 while CPU 1's executor is inside
        // its pre-park window — after its own queue and its steal scan came up
        // empty. Without the idle flag plus the wake-ticket re-check, the
        // notification lands before the park and is lost forever.
        let arrived = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        scheduler.install_pre_park_gate(Arc::clone(&arrived), Arc::clone(&resume));

        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker_scheduler = Arc::clone(&scheduler);
        let worker_executor = executors[1].clone();
        let worker = thread::spawn(move || {
            let outcome = worker_scheduler
                .take(&worker_executor)
                .map(|running| (running.thread_key(), running));
            let key = outcome.as_ref().map(|(key, _)| *key).ok();
            tx.send(key).ok();
            if let Ok((_, running)) = outcome {
                worker_scheduler.settle_exited(running).unwrap();
            }
        });

        arrived.wait();
        root.thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
        scheduler.make_runnable(key).unwrap();
        assert_eq!(scheduler.guest_cpus()[0].queue_len(), 1);
        // Widen the mask so CPU 1 is allowed to steal what CPU 0 was handed.
        root.thread().set_affinity(CpuAffinity::all(2));
        resume.wait();

        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Some(claimed)) => assert_eq!(claimed, key),
            Ok(None) => panic!("the parked executor reported no claim"),
            Err(_) => {
                // Release the parked executor so the suite does not wedge, then
                // fail: a lost wakeup is the defect this test exists for.
                scheduler.close();
                worker.join().ok();
                panic!("cross-CPU wake was lost: the executor parked and never woke");
            }
        }
        worker.join().unwrap();
    }

    #[test]
    fn residency_flush_cannot_lose_a_spare_to_bound_handoff_wake() {
        let (kernel, context) = bootstrap(12_407);
        publish(&context, 50);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let owner = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let kick = Arc::new(GuestIdleKick::default());
        let spare = scheduler
            .register_executor_bound(kick.clone(), None, true)
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&owner).unwrap();
        let token = scheduler.begin_host_wait(&running, &owner).unwrap();
        assert_eq!(spare.bound_cpu(), None);

        let arrived = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        *scheduler.queue.inner.flush_publication_gate.lock() =
            Some((arrived.clone(), resume.clone()));
        let requester = {
            let scheduler = scheduler.clone();
            let id = spare.id();
            thread::spawn(move || scheduler.request_residency_flush(id))
        };
        arrived.wait();

        // Force the handoff after the placement read, if publication permits
        // it. The corrected transaction excludes this transition until the
        // flag is visible, so park_spare must reject it instead.
        let handed_off = scheduler.queue.inner.state.try_lock().is_some();
        if handed_off {
            assert!(!spare.flush_requested());
            assert!(scheduler.try_take(&spare).unwrap().is_none());
            assert_eq!(spare.bound_cpu(), Some(GuestCpuId::new(0)));
        }
        let (park_tx, park_rx) = std::sync::mpsc::channel();
        if handed_off {
            *scheduler.queue.inner.host_park_gate.lock() = Some(park_tx);
        }
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = {
            let scheduler = scheduler.clone();
            let spare = spare.clone();
            thread::spawn(move || {
                done_tx.send(scheduler.take(&spare).map(|_| ())).unwrap();
            })
        };
        if handed_off {
            park_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // The park announcement runs under the CPU lock. Acquiring it
            // proves the worker has atomically entered its condvar wait.
            drop(scheduler.queue.inner.cpus[0].state.lock());
        }
        resume.wait();
        requester.join().unwrap();
        let result = done_rx.recv_timeout(Duration::from_secs(1));
        // Always release and join a stranded worker before asserting red.
        if result.is_err() {
            scheduler.queue.inner.cpus[0].nudge();
        }
        worker.join().unwrap();
        assert_eq!(kick.idle_wakes.load(Ordering::SeqCst), 1);
        if handed_off {
            assert!(scheduler.queue.inner.release_handoff(spare.id, false));
        }
        drop(token);
        scheduler.settle_exited(running).unwrap();
        assert!(
            matches!(result, Ok(Err(RunQueueError::FlushRequested))),
            "flush wake was lost after spare-to-bound handoff: {result:?}"
        );
    }

    /// A kick that counts the scheduler's attempts to force an executor out
    /// of its wait in the guest (EL1 plan 1d).
    #[derive(Debug, Default)]
    struct GuestIdleKick {
        inner: RecordingKick,
        idle_wakes: AtomicUsize,
        directory: parking_lot::Mutex<std::sync::Weak<super::ExecutorDirectory>>,
    }

    impl ExecutorKick for GuestIdleKick {
        fn try_bind(&self, binding: super::ExecutorBinding) -> bool {
            self.inner.try_bind(binding)
        }

        fn unbind(&self, binding: super::ExecutorBinding) {
            self.inner.unbind(binding);
        }

        fn rebind_exact_with(
            &self,
            predecessor: super::ExecutorBinding,
            successor: super::ExecutorBinding,
            publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            self.inner
                .rebind_exact_with(predecessor, successor, publish)
        }

        fn deliver_exact(&self, token: ExecutorKickToken) -> bool {
            self.inner.deliver_exact(token)
        }

        fn current_binding(&self) -> Option<super::ExecutorBinding> {
            if let Some(directory) = self.directory.lock().upgrade() {
                assert!(
                    directory.state.try_lock().is_some(),
                    "binding inspection must run outside ExecutorDirectory.state"
                );
            }
            self.inner.current_binding()
        }

        fn wake_from_guest_idle(&self) {
            self.idle_wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// kernel.scheduler.host-wait-handoff under guest scheduling: a spare
    /// that borrowed a host-waiting executor's CPU and found no thread waits
    /// in the guest holding it, and nothing but a guest-idle wake reaches it
    /// there. The returning owner must force it out so it releases the CPU;
    /// without that `go build` wedged with its stdout writer parked in
    /// `HostWaitToken::resume` for good.
    #[test]
    fn a_returning_host_waiter_wakes_the_guest_idle_borrower_of_its_cpu() {
        let (kernel, context) = bootstrap(12_406);
        publish(&context, 49);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let owner = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let borrower_kick = Arc::new(GuestIdleKick::default());
        let borrower = scheduler
            .register_executor_bound(borrower_kick.clone(), None, true)
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&owner).unwrap();
        let token = scheduler.begin_host_wait(&running, &owner).unwrap();
        // The spare takes the lent CPU, finds nothing, and would wait in the
        // guest.
        assert!(scheduler.try_take(&borrower).unwrap().is_none());
        assert!(
            borrower.bound_cpu().is_some(),
            "the spare holds the lent CPU"
        );

        // The borrower waits "in the guest" until something wakes it, then
        // rescans: it gives the CPU back and parks as a spare (closing the
        // queue ends that park). A red run times out the wait and rescans
        // anyway, so the owner below is never left blocked.
        let borrower_side = {
            let scheduler = Arc::clone(&scheduler);
            let borrower_kick = Arc::clone(&borrower_kick);
            thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while borrower_kick.idle_wakes.load(Ordering::SeqCst) == 0
                    && std::time::Instant::now() < deadline
                {
                    thread::yield_now();
                }
                let woken = borrower_kick.idle_wakes.load(Ordering::SeqCst);
                (
                    woken,
                    scheduler.try_take(&borrower).map(|taken| taken.is_some()),
                )
            })
        };
        // The owner returns from its host wait: it waits for its CPU back.
        drop(token);
        scheduler.settle_exited(running).unwrap();
        scheduler.close();
        let (woken, rescan) = borrower_side.join().unwrap();
        assert!(matches!(rescan, Err(RunQueueError::Closed)), "{rescan:?}");
        assert!(
            woken > 0,
            "the returning owner never woke the guest-idle borrower"
        );
    }

    /// A spare that borrowed a host waiter's CPU gives it back before it
    /// claims more work once the owner is ready to return (EL1 plan 1d:
    /// zone work is claimed before the run queue's own release check).
    /// `go-testing` wedged with the returning owner in `resume` and the
    /// spare running a thread it claimed from the zone on the lent CPU.
    #[test]
    fn a_spare_returns_a_lent_cpu_before_claiming_more_work() {
        let (kernel, context) = bootstrap(12_405);
        publish(&context, 48);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let owner = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let borrower = scheduler
            .register_executor_bound(Arc::new(RecordingKick::default()), None, true)
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&owner).unwrap();
        let token = scheduler.begin_host_wait(&running, &owner).unwrap();
        assert!(scheduler.try_take(&borrower).unwrap().is_none());
        assert!(
            borrower.bound_cpu().is_some(),
            "the spare holds the lent CPU"
        );
        assert!(
            !scheduler.release_lent_cpu_if_returning(&borrower),
            "the owner is still in its host call"
        );
        let borrower_side = {
            let scheduler = Arc::clone(&scheduler);
            thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    if scheduler.release_lent_cpu_if_returning(&borrower) {
                        return (true, borrower.bound_cpu());
                    }
                    if std::time::Instant::now() >= deadline {
                        return (false, borrower.bound_cpu());
                    }
                    thread::yield_now();
                }
            })
        };
        // The owner returns; it gets its CPU back once the spare releases it.
        drop(token);
        let (released, cpu) = borrower_side.join().unwrap();
        assert!(released, "the spare never gave the CPU back");
        assert_eq!(cpu, None);
        assert_eq!(owner.bound_cpu(), Some(GuestCpuId::new(0)));
        scheduler.settle_exited(running).unwrap();
    }

    /// Zone tables on the heap for a host-only test: all-zero is the valid
    /// empty state, exactly as the carrier maps them in the EL1 region.
    struct HeapZone(std::ptr::NonNull<carrick_el1_abi::ZoneTables>);

    // SAFETY: ZoneTables is atomics plus claim-protected context, shared by
    // design between host threads and vCPUs.
    unsafe impl Send for HeapZone {}
    // SAFETY: as above.
    unsafe impl Sync for HeapZone {}

    impl HeapZone {
        fn new() -> Self {
            let layout = std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>();
            // SAFETY: a non-zero-sized layout; all-zero is a valid ZoneTables.
            let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
            Self(std::ptr::NonNull::new(ptr.cast()).expect("zone allocation"))
        }
    }

    impl std::ops::Deref for HeapZone {
        type Target = carrick_el1_abi::ZoneTables;

        fn deref(&self) -> &Self::Target {
            // SAFETY: allocated in `new`, freed only in `drop`.
            unsafe { self.0.as_ref() }
        }
    }

    impl Drop for HeapZone {
        fn drop(&mut self) {
            let layout = std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>();
            // SAFETY: allocated in `new` with this layout.
            unsafe { std::alloc::dealloc(self.0.as_ptr().cast(), layout) };
        }
    }

    /// The executor side of one zone vCPU slot: the runtime's executor kick
    /// gives up the slot it drives when the run queue parks it as a spare.
    #[derive(Debug)]
    struct SlotDrivingKick {
        inner: RecordingKick,
        zone: Arc<HeapZone>,
        slot: carrick_el1_abi::SlotId,
        driver: u64,
    }

    impl std::fmt::Debug for HeapZone {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("HeapZone")
        }
    }

    impl ExecutorKick for SlotDrivingKick {
        fn try_bind(&self, binding: super::ExecutorBinding) -> bool {
            self.inner.try_bind(binding)
        }

        fn unbind(&self, binding: super::ExecutorBinding) {
            self.inner.unbind(binding);
        }

        fn rebind_exact_with(
            &self,
            predecessor: super::ExecutorBinding,
            successor: super::ExecutorBinding,
            publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            self.inner
                .rebind_exact_with(predecessor, successor, publish)
        }

        fn deliver_exact(&self, token: ExecutorKickToken) -> bool {
            self.inner.deliver_exact(token)
        }

        fn current_binding(&self) -> Option<super::ExecutorBinding> {
            self.inner.current_binding()
        }

        fn parking_spare(&self) {
            assert!(
                crate::el1_zone::leave_slot_in(&self.zone, self.slot, self.driver, None).is_ok()
            );
        }
    }

    /// Contract kernel.el1.slot-liveness: a zone slot takes work that needs
    /// an executor only while an executor that will come back to it drives
    /// it. A spare borrowing a host waiter's CPU drives a slot while it
    /// waits in the guest; when the owner is ready to return and the spare
    /// rescans, the run queue takes the CPU back inside `try_take` and parks
    /// the spare. Before this, the slot stayed live: the host, finding no
    /// vCPU in the guest, placed a service thread on that stopped slot, and
    /// no executor ever came back to serve it (cpython `concurrent_futures`
    /// wedged with the record on a `state=Host live=1` slot whose executor
    /// sat in `park_spare`). No vCPU enters the guest here, so no idle vCPU
    /// can rescue the record: the placement itself must refuse the slot.
    #[test]
    fn a_spare_gives_up_its_zone_slot_before_it_parks() {
        let (kernel, context) = bootstrap(12_408);
        publish(&context, 51);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let zone = Arc::new(HeapZone::new());
        let slot = carrick_el1_abi::SlotId::new(8);
        let owner = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let borrower = scheduler
            .register_executor_bound(
                Arc::new(SlotDrivingKick {
                    inner: RecordingKick::default(),
                    zone: Arc::clone(&zone),
                    slot,
                    driver: 2,
                }),
                None,
                true,
            )
            .unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let running = scheduler.take(&owner).unwrap();
        let token = scheduler.begin_host_wait(&running, &owner).unwrap();
        assert!(scheduler.try_take(&borrower).unwrap().is_none());
        assert!(
            borrower.bound_cpu().is_some(),
            "the spare holds the lent CPU"
        );
        // The spare waits in the guest on its slot, as its executor does,
        // then its vCPU leaves for the host.
        zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.leave_guest(
            slot,
            &crate::el1_zone::HostLockWait,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert!(zone.slot(slot).is_live());

        // The spare rescans only once its lent CPU is wanted back, so the
        // run queue (not the caller's own check) takes the CPU back inside
        // `try_take` and parks it as a spare until the queue closes.
        let borrower_side = {
            let scheduler = Arc::clone(&scheduler);
            let borrower = borrower.clone();
            thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !scheduler.queue.inner.lent_cpu_wanted_back(borrower.id())
                    && std::time::Instant::now() < deadline
                {
                    thread::yield_now();
                }
                scheduler.try_take(&borrower).map(|taken| taken.is_some())
            })
        };
        // The owner returns from its host wait; it gets its CPU back once the
        // spare gives it up.
        drop(token);
        assert_eq!(owner.bound_cpu(), Some(GuestCpuId::new(0)));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while scheduler.queue.inner.state.lock().spare_waiters == 0
            && std::time::Instant::now() < deadline
        {
            thread::yield_now();
        }
        assert_eq!(borrower.bound_cpu(), None, "the spare gave the CPU back");
        assert_eq!(
            scheduler.queue.inner.state.lock().spare_waiters,
            1,
            "the spare parks"
        );

        // Every vCPU is out of the guest: the host places a service thread.
        let service = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 77,
                serial: 770,
                mm: 7,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let placed = zone
            .place_from_host(service, &carrick_sched_core::OwedPasses::new())
            .map(|placement| placement.slot);
        assert_eq!(
            placed, None,
            "the service thread was stranded on the slot of a parked spare"
        );
        assert!(!zone.slot(slot).is_live());

        scheduler.settle_exited(running).unwrap();
        scheduler.close();
        let rescan = borrower_side.join().unwrap();
        assert!(matches!(rescan, Err(RunQueueError::Closed)), "{rescan:?}");
    }

    #[test]
    fn guest_idle_binding_inspection_runs_outside_the_directory_lock() {
        let (kernel, _) = bootstrap(12_417);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let kick = Arc::new(GuestIdleKick::default());
        let _executor = scheduler
            .register_executor_bound(kick.clone(), Some(GuestCpuId::new(0)), false)
            .unwrap();
        *kick.directory.lock() = Arc::downgrade(&scheduler.executors);
        scheduler
            .queue
            .inner
            .wake_guest_idle(Some(GuestCpuId::new(0)));
        assert_eq!(kick.idle_wakes.load(Ordering::SeqCst), 1);
        scheduler.close();
    }

    #[test]
    fn guest_idle_rescans_retain_one_announcement_and_retirement_releases_it() {
        let (kernel, _) = bootstrap(12_416);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let executor = scheduler
            .register_executor_bound(
                Arc::new(GuestIdleKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let cpu = &scheduler.queue.inner.cpus[0];
        let baseline = Arc::strong_count(cpu);
        for _ in 0..32 {
            assert!(scheduler.try_take(&executor).unwrap().is_none());
            assert_eq!(cpu.idle_executors(), 1);
            assert_eq!(Arc::strong_count(cpu), baseline + 1);
        }
        scheduler.unregister_executor(&executor).unwrap();
        assert_eq!(cpu.idle_executors(), 0);
        assert_eq!(Arc::strong_count(cpu), baseline);
        scheduler.close();
    }

    #[test]
    fn guest_idle_zone_entry_releases_the_announcement_even_without_a_row() {
        let (kernel, root) = bootstrap(12_418);
        root.thread().set_affinity(CpuAffinity::all(1));
        publish(&root, 59);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let executor = scheduler
            .register_executor_bound(
                Arc::new(GuestIdleKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let cpu = &scheduler.queue.inner.cpus[0];
        let generation = root.thread().execution_state().generation().unwrap();
        assert!(scheduler.try_take(&executor).unwrap().is_none());
        assert!(
            scheduler
                .take_zone(&executor, root.thread().key(), generation)
                .unwrap()
                .is_none()
        );
        assert_eq!(cpu.idle_executors(), 0, "zone claim ends guest idle");

        assert!(scheduler.try_take(&executor).unwrap().is_none());
        let record = carrick_el1_abi::RecordRef {
            id: carrick_el1_abi::RecordId::from_raw(1).unwrap(),
            incarnation: 7,
        };
        assert!(
            scheduler
                .adopt_zone_handback(&executor, record)
                .unwrap()
                .is_none()
        );
        assert_eq!(cpu.idle_executors(), 0, "zone handback ends guest idle");
        scheduler.close();
    }

    /// Issue #1071: a guest-idle executor waiting in `wait_in_guest` after
    /// `try_take` returns `None` retains its owned `IdleAnnouncement` on its
    /// bound CPU. Enqueuing work onto a busy CPU wakes exactly one guest-idle
    /// stealer via `wake_idle_cpu` (never a herd), and when that stealer
    /// claims its first row, `claim_taken` propagates the wake to the next
    /// guest-idle CPU for the remaining backlog.
    #[test]
    fn enqueuing_onto_a_busy_cpu_wakes_one_guest_idle_stealer_and_propagates() {
        let (kernel, root) = bootstrap(12_409);
        root.thread().set_affinity(CpuAffinity::all(3));
        let peer1 = sibling(&kernel, &root, 9_509);
        let peer2 = sibling(&kernel, &root, 9_510);
        publish(&root, 52);
        publish(&peer1, 53);
        publish(&peer2, 54);
        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(PinToCpuZero(3)),
        ));
        let exec0_kick = Arc::new(GuestIdleKick::default());
        let exec0 = scheduler
            .register_executor_bound(exec0_kick.clone(), Some(GuestCpuId::new(0)), false)
            .unwrap();
        let exec1_kick = Arc::new(GuestIdleKick::default());
        let exec1 = scheduler
            .register_executor_bound(exec1_kick.clone(), Some(GuestCpuId::new(1)), false)
            .unwrap();
        let exec2_kick = Arc::new(GuestIdleKick::default());
        let exec2 = scheduler
            .register_executor_bound(exec2_kick.clone(), Some(GuestCpuId::new(2)), false)
            .unwrap();

        scheduler.make_runnable(root.thread().key()).unwrap();
        let running0 = scheduler.take(&exec0).unwrap();
        exec0_kick.idle_wakes.store(0, Ordering::SeqCst);

        assert!(scheduler.try_take(&exec1).unwrap().is_none());
        assert!(scheduler.try_take(&exec2).unwrap().is_none());
        assert_eq!(scheduler.queue.inner.cpus[0].idle_executors(), 0);
        assert_eq!(scheduler.queue.inner.cpus[1].idle_executors(), 1);
        assert_eq!(scheduler.queue.inner.cpus[2].idle_executors(), 1);

        scheduler.make_runnable(peer1.thread().key()).unwrap();
        assert_eq!(
            exec0_kick.idle_wakes.load(Ordering::SeqCst),
            0,
            "busy CPU 0 executor must not receive a guest-idle wake"
        );
        assert_eq!(
            exec1_kick.idle_wakes.load(Ordering::SeqCst),
            1,
            "wake_idle_cpu must wake the first guest-idle stealer on CPU 1"
        );
        assert_eq!(
            exec2_kick.idle_wakes.load(Ordering::SeqCst),
            0,
            "wake_idle_cpu must wake exactly one idle CPU, never a herd"
        );

        scheduler.make_runnable(peer2.thread().key()).unwrap();
        assert_eq!(
            exec2_kick.idle_wakes.load(Ordering::SeqCst),
            0,
            "CPU 1 has not yet claimed its row, so wake_idle_cpu still targets CPU 1"
        );

        let stolen1 = scheduler
            .try_take(&exec1)
            .unwrap()
            .expect("CPU 1 steals from busy CPU 0");
        assert_eq!(
            exec2_kick.idle_wakes.load(Ordering::SeqCst),
            1,
            "claiming a row on CPU 1 must propagate the wake to guest-idle CPU 2 for the remaining backlog"
        );

        assert_eq!(scheduler.queue.inner.cpus[1].idle_executors(), 0);
        let stolen2 = scheduler
            .try_take(&exec2)
            .unwrap()
            .expect("CPU 2 steals the remaining row from busy CPU 0");
        assert_eq!(scheduler.queue.inner.cpus[2].idle_executors(), 0);
        assert_eq!(
            super::BTreeSet::from([stolen1.thread_key(), stolen2.thread_key()]),
            super::BTreeSet::from([peer1.thread().key(), peer2.thread().key()])
        );

        scheduler.settle_exited(stolen1).unwrap();
        scheduler.settle_exited(stolen2).unwrap();
        scheduler.settle_exited(running0).unwrap();
        scheduler.close();
    }

    /// Issue #1071: when `release_zone_row` falls back to a host CPU queue
    /// whose executor is busy (`!waiter_present`), it must call
    /// `wake_idle_cpu(cpu.id)` just like `enqueue` and `publish` so a
    /// guest-idle stealer on another CPU wakes to steal the row.
    #[test]
    fn releasing_a_zone_row_onto_a_busy_cpu_wakes_a_guest_idle_stealer() {
        let (kernel, root) = bootstrap(12_414);
        root.thread().set_affinity(CpuAffinity::all(2));
        let peer = sibling(&kernel, &root, 9_511);
        publish(&root, 55);
        publish(&peer, 56);
        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(PinToCpuZero(2)),
        ));
        let exec0 = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let exec1_kick = Arc::new(GuestIdleKick::default());
        let exec1 = scheduler
            .register_executor_bound(exec1_kick.clone(), Some(GuestCpuId::new(1)), false)
            .unwrap();

        scheduler.make_runnable(root.thread().key()).unwrap();
        let running0 = scheduler.take(&exec0).unwrap();
        assert!(scheduler.try_take(&exec1).unwrap().is_none());
        assert_eq!(exec1_kick.idle_wakes.load(Ordering::SeqCst), 0);

        let inner = &scheduler.queue.inner;
        let peer_key = QueueKey {
            thread: peer.thread().key(),
            generation: peer.thread().execution_state().generation().unwrap(),
        };
        // Exercise the real zone publication fallback with no live zone slot.
        inner.enqueue_zone(super::QueueRow {
            key: peer_key,
            thread: Arc::clone(peer.thread()),
            closing_authorized: false,
        });

        assert_eq!(
            exec1_kick.idle_wakes.load(Ordering::SeqCst),
            1,
            "release_zone_row onto busy CPU 0 must wake the guest-idle stealer on CPU 1"
        );
        let stolen = scheduler
            .try_take(&exec1)
            .unwrap()
            .expect("CPU 1 steals the released zone row from CPU 0");
        assert_eq!(stolen.thread_key(), peer.thread().key());

        scheduler.settle_exited(stolen).unwrap();
        scheduler.settle_exited(running0).unwrap();
        scheduler.close();
    }

    /// Issue #1071: when a row is enqueued onto `CPU 0` while a borrowed spare
    /// is guest-idle on `CPU 0`, `enqueue` sees `waiter_present == true` on
    /// `CPU 0` and wakes only the borrower on `CPU 0`. If that borrower then
    /// releases its handoff (`release_handoff`) before claiming the row,
    /// `CPU 0` goes offline with the row still queued (`host_queued > 0`);
    /// `release_handoff` must call `wake_idle_cpu(cpu)` so a guest-idle
    /// stealer on another CPU wakes to steal the stranded row.
    #[test]
    fn releasing_a_handoff_with_a_row_already_host_queued_wakes_a_guest_idle_stealer() {
        let (kernel, root) = bootstrap(12_415);
        root.thread().set_affinity(CpuAffinity::all(2));
        let peer = sibling(&kernel, &root, 9_512);
        publish(&root, 57);
        publish(&peer, 58);
        let scheduler = scheduler_with_cpus(kernel, 2);
        let exec0 = scheduler
            .register_executor_bound(
                Arc::new(RecordingKick::default()),
                Some(GuestCpuId::new(0)),
                false,
            )
            .unwrap();
        let borrower_kick = Arc::new(GuestIdleKick::default());
        let borrower = scheduler
            .register_executor_bound(borrower_kick.clone(), None, true)
            .unwrap();
        let exec1_kick = Arc::new(GuestIdleKick::default());
        let exec1 = scheduler
            .register_executor_bound(exec1_kick.clone(), Some(GuestCpuId::new(1)), false)
            .unwrap();

        scheduler.make_runnable(root.thread().key()).unwrap();
        let running0 = scheduler.take(&exec0).unwrap();
        let token = scheduler.begin_host_wait(&running0, &exec0).unwrap();

        // Both the borrower on CPU 0 and exec1 on CPU 1 enter wait_in_guest.
        assert!(scheduler.try_take(&borrower).unwrap().is_none());
        assert_eq!(borrower.bound_cpu(), Some(GuestCpuId::new(0)));
        assert!(scheduler.try_take(&exec1).unwrap().is_none());
        borrower_kick.idle_wakes.store(0, Ordering::SeqCst);
        exec1_kick.idle_wakes.store(0, Ordering::SeqCst);

        // Enqueue `peer`: both CPUs have `queued: 0, idle: 1, bound: 1`, so
        // `select_cpu` picks CPU 0 and `waiter_present` is true on CPU 0.
        // Only the borrower on CPU 0 is woken; CPU 1 is not woken yet.
        scheduler.make_runnable(peer.thread().key()).unwrap();
        assert_eq!(borrower_kick.idle_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(exec1_kick.idle_wakes.load(Ordering::SeqCst), 0);

        // The borrower releases its lent CPU before claiming `peer`, leaving
        // `peer` host-queued on CPU 0 with no driver on CPU 0.
        assert!(
            scheduler.queue.inner.release_handoff(borrower.id(), false),
            "borrower releases its lent CPU while peer is still host-queued on CPU 0"
        );
        assert_eq!(scheduler.queue.inner.cpus[0].idle_executors(), 0);
        assert_eq!(
            exec1_kick.idle_wakes.load(Ordering::SeqCst),
            1,
            "release_handoff with a row still host-queued on CPU 0 must wake CPU 1"
        );
        let stolen = scheduler
            .try_take(&exec1)
            .unwrap()
            .expect("CPU 1 steals the row stranded on CPU 0 when the handoff released");
        assert_eq!(stolen.thread_key(), peer.thread().key());

        drop(token);
        scheduler.settle_exited(stolen).unwrap();
        scheduler.settle_exited(running0).unwrap();
        scheduler.close();
    }

    #[test]
    fn close_drains_with_spare_executors_parked() {
        let (kernel, root) = bootstrap(12_407);
        publish(&root, 50);
        let scheduler = scheduler_with_cpus(kernel, 2);
        let closed = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(5));
        let mut workers = Vec::new();
        for index in 0..4 {
            // Two bound `M`s and two spares, exactly the shape the pool starts.
            let is_spare = index >= 2;
            let scheduler = Arc::clone(&scheduler);
            let closed = Arc::clone(&closed);
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                let executor = scheduler
                    .register_executor_bound(Arc::new(RecordingKick::default()), None, is_spare)
                    .unwrap();
                assert_eq!(executor.is_spare(), is_spare);
                assert_eq!(executor.bound_cpu().is_none(), is_spare);
                barrier.wait();
                loop {
                    match scheduler.take(&executor) {
                        Ok(running) => scheduler.settle_exited(running).unwrap(),
                        Err(RunQueueError::Closed) => {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        Err(RunQueueError::ControlPoked) => continue,
                        Err(error) => panic!("unexpected take error: {error:?}"),
                    }
                }
            }));
        }
        barrier.wait();
        while scheduler.waiter_count() != 4 {
            thread::yield_now();
        }

        scheduler.close();
        scheduler.wait_closed();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(closed.load(Ordering::SeqCst), 4, "spares observe the close");
    }
    /// The `SchedulerGenerationObserver` a reap races: it removes the target's
    /// registry record and THEN reports the mismatch, which is exactly what
    /// `SubmissionAuthority::rollover_exact` does when its
    /// `with_live_active_scheduler_thread` liveness check finds nothing.
    #[derive(Debug)]
    struct ReapingObserver {
        kernel: Arc<Kernel>,
        task: crate::kernel::ids::TaskId,
        /// Which transition kind the reap races. Real reaps race whichever
        /// transition the target happened to be taking, so every settlement
        /// kind has to survive one, not just `Runnable`.
        on_kind: super::SchedulerGenerationTransition,
        fired: AtomicUsize,
    }

    impl ReapingObserver {
        fn on(
            kernel: &Arc<Kernel>,
            context: &KernelContext,
            on_kind: super::SchedulerGenerationTransition,
        ) -> Arc<Self> {
            Arc::new(Self {
                kernel: Arc::clone(kernel),
                task: context.thread().task_key().id,
                on_kind,
                fired: AtomicUsize::new(0),
            })
        }

        fn install(self: &Arc<Self>, scheduler: &Scheduler) {
            scheduler
                .install_generation_observer(
                    Arc::clone(self) as Arc<dyn super::SchedulerGenerationObserver>
                )
                .unwrap();
        }
    }

    impl super::SchedulerGenerationObserver for ReapingObserver {
        fn transition(
            &self,
            _thread: crate::kernel::objects::ThreadKey,
            _predecessor: crate::kernel::objects::ExecutionGeneration,
            _successor: crate::kernel::objects::ExecutionGeneration,
            kind: super::SchedulerGenerationTransition,
        ) -> Result<(), RunQueueError> {
            if kind != self.on_kind {
                return Ok(());
            }
            self.fired.fetch_add(1, Ordering::SeqCst);
            assert!(self.kernel.reap_task_record_for_test(self.task));
            Err(RunQueueError::AuthorityMismatch)
        }
    }

    /// The observer shape the real `HvpatchTaskBindingDirectory` has: it holds
    /// the target's `SubmissionAuthority` inside its binding record, and when
    /// its rollover fails it RE-INSERTS that record under the PREDECESSOR key
    /// (`crates/carrick-runtime/src/vcpu_loop/executor.rs`,
    /// `SchedulerGenerationObserver::transition`).
    ///
    /// That re-insert is correct for a live target — the next attempt resolves
    /// it — and a leak for a reaped one: no successor is ever published, no
    /// executor ever runs that generation, so no exit or exec path retires the
    /// record. The authority it holds retains a drain obligation, so teardown never
    /// finishes closing.
    #[derive(Debug)]
    struct AuthorityHoldingReapingObserver {
        kernel: Arc<Kernel>,
        task: crate::kernel::ids::TaskId,
        on_kind: super::SchedulerGenerationTransition,
        held: parking_lot::Mutex<
            BTreeMap<
                (
                    crate::kernel::objects::ThreadKey,
                    crate::kernel::objects::ExecutionGeneration,
                ),
                super::SubmissionAuthority,
            >,
        >,
        fired: AtomicUsize,
        retired: parking_lot::Mutex<
            Vec<(
                crate::kernel::objects::ThreadKey,
                crate::kernel::objects::ExecutionGeneration,
            )>,
        >,
    }

    impl super::SchedulerGenerationObserver for AuthorityHoldingReapingObserver {
        fn transition(
            &self,
            thread: crate::kernel::objects::ThreadKey,
            predecessor: crate::kernel::objects::ExecutionGeneration,
            successor: crate::kernel::objects::ExecutionGeneration,
            kind: super::SchedulerGenerationTransition,
        ) -> Result<(), RunQueueError> {
            let mut held = self.held.lock();
            let Some(record) = held.remove(&(thread, predecessor)) else {
                return Ok(());
            };
            if kind != self.on_kind {
                held.insert((thread, successor), record);
                return Ok(());
            }
            self.fired.fetch_add(1, Ordering::SeqCst);
            assert!(self.kernel.reap_task_record_for_test(self.task));
            // The rollover the real directory attempts fails against a reaped
            // target, and it puts the record back where it came from.
            held.insert((thread, predecessor), record);
            Err(RunQueueError::AuthorityMismatch)
        }

        fn retire_reaped(
            &self,
            thread: crate::kernel::objects::ThreadKey,
            predecessor: crate::kernel::objects::ExecutionGeneration,
        ) {
            self.retired.lock().push((thread, predecessor));
            self.held.lock().remove(&(thread, predecessor));
        }
    }

    /// An observer whose transition drops the task's registry record and
    /// records NOTHING else: the thread is in no live task, no zombie and no
    /// retirement, so the kernel graph cannot prove that generation terminal.
    #[derive(Debug)]
    struct RecordDroppingObserver {
        kernel: Arc<Kernel>,
        task: crate::kernel::ids::TaskId,
        on_kind: super::SchedulerGenerationTransition,
        held: parking_lot::Mutex<
            BTreeMap<
                (
                    crate::kernel::objects::ThreadKey,
                    crate::kernel::objects::ExecutionGeneration,
                ),
                super::SubmissionAuthority,
            >,
        >,
        retired: parking_lot::Mutex<
            Vec<(
                crate::kernel::objects::ThreadKey,
                crate::kernel::objects::ExecutionGeneration,
            )>,
        >,
    }

    impl super::SchedulerGenerationObserver for RecordDroppingObserver {
        fn transition(
            &self,
            thread: crate::kernel::objects::ThreadKey,
            predecessor: crate::kernel::objects::ExecutionGeneration,
            successor: crate::kernel::objects::ExecutionGeneration,
            kind: super::SchedulerGenerationTransition,
        ) -> Result<(), RunQueueError> {
            let mut held = self.held.lock();
            let Some(record) = held.remove(&(thread, predecessor)) else {
                return Ok(());
            };
            if kind != self.on_kind {
                held.insert((thread, successor), record);
                return Ok(());
            }
            assert!(self.kernel.drop_task_record_for_test(self.task));
            held.insert((thread, predecessor), record);
            Err(RunQueueError::AuthorityMismatch)
        }

        fn retire_reaped(
            &self,
            thread: crate::kernel::objects::ThreadKey,
            predecessor: crate::kernel::objects::ExecutionGeneration,
        ) {
            self.retired.lock().push((thread, predecessor));
            self.held.lock().remove(&(thread, predecessor));
        }
    }

    /// A wake whose target is reaped in flight must leave NOTHING holding the
    /// queue open. `reap_task_record_for_test` retires the task's threads the
    /// way a real reap does, so the kernel graph can still prove the target
    /// terminal after its live record is gone — which is what separates this
    /// from the lost-transition case above.
    ///
    /// Round 3 stopped the reaped rejection from killing the executor and from
    /// publishing an unreachable successor, which is what the two settlement
    /// tests above assert. It did not close the other half: the observer still
    /// holds the predecessor's `SubmissionAuthority`, and `drain_ready()`
    /// counts it. Red against round 3 with `active authorities left = 1` and a
    /// queue that never reports drained.
    #[test]
    fn a_wake_whose_target_was_reaped_retires_the_authority_it_stranded() {
        let (kernel, root) = bootstrap(12_411);
        publish(&root, 81);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let key = root.thread().key();
        let generation = root
            .thread()
            .execution_state()
            .generation()
            .expect("published root generation");
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();

        let authority = scheduler.admit_root(key, generation).unwrap();
        assert_eq!(
            scheduler.queue.active_authority_count(),
            1,
            "the root authority is live before the reap"
        );

        scheduler.make_runnable(key).unwrap();
        // The wake above owns the edge but its row is held: an admitted
        // submission has no resolvable binding until it publishes. Publish it,
        // exactly as activation does, so there is a claimable row to take.
        authority
            .publish(&scheduler, Arc::clone(root.thread()))
            .expect("activation publishes the admitted row");
        let running = scheduler.take(&executor).unwrap();
        let claimed_generation = running.generation();

        let observer = Arc::new(AuthorityHoldingReapingObserver {
            kernel: Arc::clone(&kernel),
            task: root.thread().task_key().id,
            on_kind: super::SchedulerGenerationTransition::Runnable,
            held: parking_lot::Mutex::new(BTreeMap::from([((key, claimed_generation), authority)])),
            fired: AtomicUsize::new(0),
            retired: parking_lot::Mutex::new(Vec::new()),
        });
        scheduler
            .install_generation_observer(
                Arc::clone(&observer) as Arc<dyn super::SchedulerGenerationObserver>
            )
            .unwrap();

        let successor = scheduler
            .settle_runnable_successor(running)
            .expect("a yield whose target was reaped settles; it never fails the executor");
        assert_eq!(observer.fired.load(Ordering::SeqCst), 1);
        assert_eq!(successor, super::SettlementDisposition::TargetReaped);

        assert_eq!(
            scheduler.queue.active_authority_count(),
            0,
            "a reaped target strands no submission authority"
        );
        assert_eq!(
            observer.retired.lock().as_slice(),
            &[(key, claimed_generation)],
            "the scheduler names the exact predecessor record it stranded"
        );
        assert!(
            scheduler.queue.drain_ready_for_test(),
            "the queue can finish closing after a reaped wake"
        );
    }

    /// Both directions of the rejection classification, which is the whole
    /// width of the swallow. Only the reaped direction may become a no-op; a
    /// rejection naming a thread that is STILL LIVE is a lost exact transition
    /// and is fatal, and round 2's `if let Err(_)` could not tell them apart.
    #[test]
    fn a_transition_rejection_is_fatal_unless_the_target_left_the_graph() {
        assert_eq!(
            super::classify_transition_rejection(super::SchedulerTargetLiveness::Terminal),
            super::TransitionRejection::TargetReaped,
        );
        assert_eq!(
            super::classify_transition_rejection(super::SchedulerTargetLiveness::Reachable),
            super::TransitionRejection::LostExactTransition,
        );
    }

    /// A yield/preempt settlement whose target is reaped in flight must still
    /// unbind the executor and finish the claim.
    ///
    /// Round 2 left `observe_generation_transition`'s rejection propagating
    /// out of every `settle_*`, and each of them returns BEFORE
    /// `executors.unbind` and `running.finish_claim()`. The executor loop
    /// stringifies that settlement error directly, which is the captured
    /// `executor worker died index=5 error=exact thread generation is not
    /// live` in `target/conformance/raw/conf-60360-c00.err`; the abandoned
    /// binding then failed the terminal ASID retirement and dropped a
    /// published HVPatch MM authority — `carrick: FATAL: ... published HVPatch
    /// inventory dropped before exact retirement`.
    #[test]
    fn a_yield_whose_target_was_reaped_settles_instead_of_killing_the_executor() {
        let (kernel, root) = bootstrap(12_409);
        publish(&root, 61);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let key = root.thread().key();
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();

        scheduler.make_runnable(key).unwrap();
        let running = scheduler.take(&executor).unwrap();

        let observer = ReapingObserver::on(
            &kernel,
            &root,
            super::SchedulerGenerationTransition::Runnable,
        );
        observer.install(&scheduler);

        let successor = scheduler
            .settle_runnable_successor(running)
            .expect("a yield whose target was reaped settles; it never fails the executor");
        assert_eq!(observer.fired.load(Ordering::SeqCst), 1);
        assert_eq!(
            successor,
            super::SettlementDisposition::TargetReaped,
            "a reaped target has no reachable successor to report"
        );
        assert!(
            kick.current_binding().is_none(),
            "the executor is unbound, so its next claim is not refused as busy"
        );
        assert_eq!(
            scheduler.queued_len(),
            0,
            "the unreachable successor is never published as a run-queue row"
        );
    }

    /// The same abandonment on the blocking path: a task that parks while its
    /// task record is reaped must still release the executor.
    #[test]
    fn a_block_whose_target_was_reaped_settles_instead_of_killing_the_executor() {
        let (kernel, root) = bootstrap(12_410);
        publish(&root, 71);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let key = root.thread().key();
        let kick = Arc::new(RecordingKick::default());
        let executor = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();

        scheduler.make_runnable(key).unwrap();
        let running = scheduler.take(&executor).unwrap();

        let observer = ReapingObserver::on(
            &kernel,
            &root,
            super::SchedulerGenerationTransition::Blocked,
        );
        observer.install(&scheduler);

        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .expect("a park whose target was reaped settles; it never fails the executor");
        assert_eq!(observer.fired.load(Ordering::SeqCst), 1);
        assert!(
            kick.current_binding().is_none(),
            "the executor is unbound, so its next claim is not refused as busy"
        );
        assert_eq!(scheduler.queued_len(), 0);
    }

    /// #2420: the first executor death is the carrier's verdict, every run
    /// wait hears it exactly once, and a wait enrolled after the death still
    /// hears it.
    #[test]
    fn executor_death_is_one_verdict_delivered_to_early_and_late_waits() {
        #[derive(Default)]
        struct Heard(parking_lot::Mutex<Vec<String>>);
        impl super::ExecutorDeathObserver for Heard {
            fn executor_died(&self, death: &super::ExecutorDeath) {
                self.0.lock().push(death.to_string());
            }
        }
        let (kernel, _root) = bootstrap(12_411);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let early = Arc::new(Heard::default());
        scheduler
            .observe_executor_death(Arc::clone(&early) as Arc<dyn super::ExecutorDeathObserver>);
        assert!(scheduler.executor_death().is_none());

        let death = super::ExecutorDeath {
            executor: executor.id(),
            worker: 3,
            error: "native owed return of MM".to_owned(),
        };
        assert!(scheduler.publish_executor_death(death.clone()));
        assert!(
            !scheduler.publish_executor_death(super::ExecutorDeath {
                error: "a later death".to_owned(),
                ..death.clone()
            }),
            "the first death is the verdict"
        );
        let late = Arc::new(Heard::default());
        scheduler
            .observe_executor_death(Arc::clone(&late) as Arc<dyn super::ExecutorDeathObserver>);

        assert_eq!(scheduler.executor_death(), Some(death.clone()));
        let expected = format!(
            "executor worker died index=3 executor={} error=native owed return of MM",
            executor.id().raw()
        );
        assert_eq!(*early.0.lock(), vec![expected.clone()]);
        assert_eq!(*late.0.lock(), vec![expected]);
    }

    #[test]
    fn a_wake_whose_target_was_reaped_is_rejected_not_fatal() {
        let (kernel, root) = bootstrap(12_408);
        publish(&root, 51);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let key = root.thread().key();
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();

        // Put the thread in the state a producer wakes from.
        scheduler.make_runnable(key).unwrap();
        let running = scheduler.take(&executor).unwrap();
        scheduler
            .settle_blocked(running, BlockedReason::HostWait)
            .unwrap();

        let observer = ReapingObserver::on(
            &kernel,
            &root,
            super::SchedulerGenerationTransition::Runnable,
        );
        observer.install(&scheduler);

        // Linux answers a wake of a task that has already been reaped with a
        // no-op — not an abort, and not an error for the waker to carry.
        // This aborted the whole carrier before the rejection landed
        // ("scheduler generation observer lost exact transition ...
        // kernel_view=thread absent from registry"), and then FAILED the
        // waker, which for an executor means "executor worker died
        // error=exact thread generation is not live" and a cascade into a
        // carrier FATAL (`conf-35614-c00`, go_types under load).
        let disposition = scheduler
            .wake(key)
            .expect("a wake whose target was reaped is a no-op, never an error");
        assert_eq!(disposition, WakeDisposition::Pending);
        assert_eq!(observer.fired.load(Ordering::SeqCst), 1);
        assert_eq!(scheduler.queued_len(), 0, "nothing was published");
    }

    /// `scheduler_summary` must return. It is the only reader the kernel-debug
    /// endpoint and the post-mortem sink have, and it took the run-queue state
    /// mutex and then called `waiter_count`, which takes the SAME mutex — a
    /// non-reentrant `parking_lot::Mutex`, so every call self-deadlocked the
    /// calling thread while holding the lock the whole carrier drains through.
    /// Measured on `test_compile` (target/perf/wedges/cmp-sched-1/bt-all.txt):
    /// thread #1 blocked at `waiter_count` scheduler.rs:2272 holding
    /// `0x13a752ec8` acquired at `scheduler_summary` scheduler.rs:3579.
    #[test]
    fn scheduler_summary_returns_and_does_not_self_deadlock() {
        let (kernel, context) = bootstrap(12_600);
        publish(&context, 1);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let probe = Arc::clone(&scheduler);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let summary = probe.scheduler_summary();
            let _ = tx.send(summary);
        });
        let summary = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("scheduler_summary must return; it deadlocked on its own state mutex");
        worker.join().expect("summary probe thread");
        assert_eq!(summary.lifecycle, "open");
        assert_eq!(
            summary.waiters,
            super::WaiterCensus::Exact(0),
            "nothing else held a run-queue lock, so the census is exact"
        );
    }

    /// The liveness/post-mortem sink has to be able to speak in exactly the
    /// wedged state it exists to describe, so its scheduler reader must never
    /// block on the run-queue state mutex: it reports `run_queue_locked`
    /// instead of joining the queue behind whoever holds it.
    #[test]
    fn scheduler_summary_reports_run_queue_locked_instead_of_blocking() {
        let (kernel, context) = bootstrap(12_601);
        publish(&context, 1);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let held = scheduler.queue.inner.state.lock();
        let probe = Arc::clone(&scheduler);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = tx.send(probe.scheduler_summary());
        });
        let summary = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the sink must judge while another thread holds the run-queue state mutex");
        assert_eq!(
            summary.waiters,
            super::WaiterCensus::RunQueueLocked,
            "the contended read is a named finding, not a silent zero"
        );
        assert_eq!(
            summary.lifecycle, "open",
            "lifecycle is published atomically and stays readable"
        );
        drop(held);
        worker.join().expect("summary probe thread");
    }

    #[test]
    fn controller_close_parked_executor_wakes_runs_and_retires_across_census_race() {
        let (kernel, root) = bootstrap(12_550);
        publish(&root, 10);
        let root_generation = root.thread().execution_state().generation().unwrap();
        let scheduler = Arc::new(Scheduler::new(kernel));
        let root_authority = scheduler
            .admit_root(root.thread().key(), root_generation)
            .unwrap();

        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();
        let (worker_ready_tx, worker_ready_rx) = std::sync::mpsc::channel();
        let (worker_tx, worker_rx) = std::sync::mpsc::channel();
        let worker_scheduler = Arc::clone(&scheduler);
        let worker_registration = registration.clone();
        let worker = thread::spawn(move || {
            worker_ready_tx.send(()).expect("worker ready");
            let running = match worker_scheduler.take(&worker_registration) {
                Ok(running) => running,
                Err(error) => panic!("take row failed: {error:?}"),
            };
            worker_scheduler
                .settle_exited(running)
                .expect("settle exited");
            worker_scheduler
                .unregister_executor(&worker_registration)
                .expect("unregister executor");
            worker_tx.send(()).expect("worker finished");
        });

        worker_ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker started");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while scheduler.waiter_count() != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for executor to park"
            );
            thread::yield_now();
        }

        let (census_arrived_tx, census_arrived_rx) = std::sync::mpsc::channel();
        let (census_resume_tx, census_resume_rx) = std::sync::mpsc::channel();
        let (unpark_tx, unpark_rx) = std::sync::mpsc::channel();
        scheduler.install_close_census_gate(census_arrived_tx, census_resume_rx);
        scheduler.install_post_unpark_epoch_gate(unpark_tx);

        let close_scheduler = Arc::clone(&scheduler);
        let close_thread = thread::spawn(move || {
            close_scheduler.close();
        });

        census_arrived_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("close reached census");

        // While close is paused after census, wake the parked executor:
        root_authority
            .publish(&scheduler, Arc::clone(root.thread()))
            .unwrap();

        // Wait for the worker to unpark and read the epoch:
        unpark_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker unparked and read epoch");

        // Release close() so epoch publication and state unlock complete:
        census_resume_tx.send(()).unwrap();
        close_thread.join().expect("close thread joined");

        // Wait for the worker to finish execution and unregister:
        worker_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker must wake, run, and unregister");
        worker.join().expect("join worker");

        drop(root_authority);

        // Snapshot state in one scope and drop lock before assert:
        let (lifecycle, expected, observed) = {
            let state = scheduler.queue.inner.state.lock();
            (
                state.lifecycle,
                state.close_waiters_expected,
                state.closed_waiter_observations,
            )
        };

        assert_eq!(
            observed, expected,
            "close waiter observations must equal expected waiters (lifecycle={lifecycle:?})"
        );
        assert_eq!(
            lifecycle,
            super::QueueLifecycle::Closed,
            "run queue must be closed after all waiters observe/retire"
        );

        scheduler.wait_closed();
    }

    #[test]
    fn unused_birth_capacity_does_not_keep_two_exiting_tasks_in_close() {
        use crate::kernel::thread_adoption::{
            ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
        };
        #[derive(Debug)]
        struct BirthFactory {
            scheduler: std::sync::Weak<Scheduler>,
            owner: crate::kernel::objects::TaskKey,
            task: std::sync::Weak<crate::kernel::objects::Task>,
        }
        impl ThreadBirthAdoptionFactory for BirthFactory {
            fn executable_births(&self) -> bool {
                true
            }
            fn owner(&self) -> crate::kernel::objects::TaskKey {
                self.owner
            }
            fn reserve(
                &self,
                thread: crate::kernel::objects::ThreadKey,
            ) -> Option<ThreadBirthAdoptionReservation> {
                let scheduler = self.scheduler.upgrade()?;
                let task = self.task.upgrade()?;
                let submission = scheduler.reserve_process_birth(&task, thread).ok()?;
                Some(ThreadBirthAdoptionReservation::new(
                    self.owner, thread, submission,
                ))
            }
        }
        let (kernel, root) = bootstrap(23_978);
        let peer = process_child(&kernel, &root, 23_979, "closing-peer");
        let scheduler = scheduler_with_cpus(Arc::clone(&kernel), 2);
        for (index, context) in [&root, &peer].into_iter().enumerate() {
            context
                .task()
                .install_thread_adoption_factory(Arc::new(BirthFactory {
                    scheduler: Arc::downgrade(&scheduler),
                    owner: context.task().key(),
                    task: Arc::downgrade(context.task()),
                }))
                .unwrap();
            // The real ledger replenishes standing runtime reservations.
            let priming = sibling(&kernel, context, 24_000 + index as i32);
            kernel.exit_thread(&priming, None).unwrap();
            publish(context, 978 + index as u64);
            scheduler.make_runnable(context.thread().key()).unwrap();
        }
        assert!(
            scheduler.queue.active_authority_count() > 0,
            "real unused birth submissions retain drain work before close"
        );
        let first = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let second = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let root_running = scheduler.take(&first).unwrap();
        let peer_running = scheduler.take(&second).unwrap();
        scheduler.close_and_retire_unused_birth_capacity();
        assert_eq!(scheduler.claimed(), 2);
        assert_eq!(
            scheduler.queue.active_authority_count(),
            0,
            "unused birth reservations must retire before joining executors"
        );
        for context in [&peer, &root] {
            kernel
                .exit_task_key_eventually(
                    context.task().key(),
                    crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
                )
                .unwrap();
        }
        scheduler.settle_exited(root_running).unwrap();
        scheduler.settle_exited(peer_running).unwrap();
        assert_eq!(scheduler.queued_len(), 0);
        assert_eq!(scheduler.claimed(), 0);
        assert_eq!(scheduler.queue.inner.active_wake_admissions(), 0);
        assert!(scheduler.queue.drain_ready_for_test());
        assert_eq!(
            scheduler.queue.inner.state.lock().lifecycle,
            super::QueueLifecycle::Closed
        );
        scheduler.unregister_executor(&first).unwrap();
        scheduler.unregister_executor(&second).unwrap();
    }

    #[test]
    fn closing_undrained_executor_parks_until_last_obligation_retires() {
        let (kernel, root) = bootstrap(22_978);
        publish(&root, 978);
        let scheduler = scheduler_with_cpus(kernel, 1);
        let authority = scheduler
            .admit_root(
                root.thread().key(),
                root.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        let executor = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        scheduler.close();
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        *scheduler.queue.inner.host_park_gate.lock() = Some(parked_tx);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker_scheduler = Arc::clone(&scheduler);
        let worker = thread::spawn(move || {
            let result = worker_scheduler.take(&executor);
            worker_scheduler.unregister_executor(&executor).unwrap();
            done_tx
                .send(matches!(result, Err(RunQueueError::Closed)))
                .unwrap();
        });
        let parked = parked_rx.recv_timeout(Duration::from_secs(2));
        // Release even on red so the witness never leaves a spinning actor.
        drop(authority);
        assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        worker.join().unwrap();
        assert!(parked.is_ok(), "Closing + undrained must park, not spin");
        assert!(scheduler.queue.drain_ready_for_test());
    }

    #[test]
    fn drain_work_is_owned_by_an_unactivated_queue_claim() {
        let (kernel, root) = bootstrap(12_557);
        publish(&root, 17);
        let scheduler = Scheduler::new(kernel);
        let authority = scheduler
            .admit_root(
                root.thread().key(),
                root.thread().execution_state().generation().unwrap(),
            )
            .unwrap();
        authority
            .publish(&scheduler, Arc::clone(root.thread()))
            .unwrap();
        drop(authority);
        let registration = scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        let claim = scheduler.queue.take(&registration, None, None).unwrap();
        scheduler.close();
        assert_eq!(
            scheduler.queue.inner.state.lock().lifecycle,
            super::QueueLifecycle::Closing
        );
        drop(claim);
        assert_eq!(
            scheduler.queue.inner.state.lock().lifecycle,
            super::QueueLifecycle::Closed
        );
        assert_eq!(scheduler.claimed(), 0);
    }

    #[test]
    fn controller_close_normal_wake_and_exit() {
        let (kernel, root) = bootstrap(12_551);
        publish(&root, 11);
        let root_generation = root.thread().execution_state().generation().unwrap();
        let scheduler = Arc::new(Scheduler::new(kernel));
        let root_authority = scheduler
            .admit_root(root.thread().key(), root_generation)
            .unwrap();

        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        *scheduler.queue.inner.host_park_gate.lock() = Some(parked_tx);
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (worker_tx, worker_rx) = std::sync::mpsc::channel();
        let worker_scheduler = Arc::clone(&scheduler);
        let worker_registration = registration.clone();
        let worker = thread::spawn(move || {
            DRAIN_OBSERVATION_GATE.with_borrow_mut(|gate| {
                *gate = Some(DrainObservationGate {
                    // maybe_finish_close checks first; force the subsequent
                    // check that decides whether take returns Closed.
                    skip: 1,
                    arrived: observed_tx,
                    resume: resume_rx,
                });
            });
            let running = match worker_scheduler.take(&worker_registration) {
                Ok(running) => running,
                Err(error) => panic!("take row failed: {error:?}"),
            };
            worker_scheduler
                .settle_exited(running)
                .expect("settle exited");
            match worker_scheduler.take(&worker_registration) {
                Err(RunQueueError::Closed) => {}
                other => panic!("expected Closed on second take, got {other:?}"),
            }
            worker_scheduler
                .unregister_executor(&worker_registration)
                .expect("unregister executor");
            worker_tx.send(()).expect("worker finished");
        });

        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker parked before close");

        scheduler.close();
        observed_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("close woke the worker and it rechecked the empty queue");
        root_authority
            .publish(&scheduler, Arc::clone(root.thread()))
            .unwrap();
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let publisher = thread::spawn(move || {
            AUTHORITY_RELEASED.with_borrow_mut(|gate| *gate = Some(released_tx));
            drop(root_authority);
        });
        released_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("publication replaced the last authority with queued work");
        resume_tx.send(()).unwrap();
        publisher.join().unwrap();

        worker_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker must finish and unregister");
        worker.join().expect("join worker");

        let (lifecycle, expected, observed) = {
            let state = scheduler.queue.inner.state.lock();
            (
                state.lifecycle,
                state.close_waiters_expected,
                state.closed_waiter_observations,
            )
        };
        assert_eq!(observed, expected);
        assert_eq!(lifecycle, super::QueueLifecycle::Closed);
        scheduler.wait_closed();
    }

    #[test]
    fn controller_close_spare_executor_parks_and_retires() {
        let (kernel, _root) = bootstrap(12_552);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler
            .register_executor_bound(Arc::clone(&kick) as Arc<dyn ExecutorKick>, None, true)
            .unwrap();
        assert!(registration.is_spare());

        let (spare_ready_tx, spare_ready_rx) = std::sync::mpsc::channel();
        let (spare_tx, spare_rx) = std::sync::mpsc::channel();
        let spare_scheduler = Arc::clone(&scheduler);
        let spare_registration = registration.clone();
        let spare_worker = thread::spawn(move || {
            spare_ready_tx.send(()).expect("spare ready");
            match spare_scheduler.take(&spare_registration) {
                Err(RunQueueError::Closed) => {}
                other => panic!("expected Closed, got {other:?}"),
            }
            spare_scheduler
                .unregister_executor(&spare_registration)
                .expect("unregister spare");
            spare_tx.send(()).expect("spare finished");
        });

        spare_ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("spare started");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while scheduler.waiter_count() != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for spare executor to park"
            );
            thread::yield_now();
        }

        scheduler.close();

        spare_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("spare finished");
        spare_worker.join().expect("join spare worker");

        let (lifecycle, expected, observed) = {
            let state = scheduler.queue.inner.state.lock();
            (
                state.lifecycle,
                state.close_waiters_expected,
                state.closed_waiter_observations,
            )
        };
        assert_eq!(observed, expected);
        assert_eq!(expected, 1);
        assert_eq!(lifecycle, super::QueueLifecycle::Closed);
        scheduler.wait_closed();
    }

    #[test]
    fn controller_close_before_and_after_park() {
        // Case A: Close before park
        {
            let (kernel, _root) = bootstrap(12_553);
            let scheduler = Arc::new(Scheduler::new(kernel));
            let kick = Arc::new(RecordingKick::default());
            let registration = scheduler
                .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
                .unwrap();

            scheduler.close();

            // When take is called after close:
            match scheduler.take(&registration) {
                Err(RunQueueError::Closed) => {}
                other => panic!("expected Closed, got {other:?}"),
            }
            scheduler.unregister_executor(&registration).unwrap();

            let (lifecycle, expected, observed) = {
                let state = scheduler.queue.inner.state.lock();
                (
                    state.lifecycle,
                    state.close_waiters_expected,
                    state.closed_waiter_observations,
                )
            };
            assert_eq!(expected, 0, "executor was not parked at close time");
            assert_eq!(observed, 0, "no observation should be recorded");
            assert_eq!(lifecycle, super::QueueLifecycle::Closed);
            scheduler.wait_closed();
        }

        // Case B: Close after park
        {
            let (kernel, _root) = bootstrap(12_554);
            let scheduler = Arc::new(Scheduler::new(kernel));
            let kick = Arc::new(RecordingKick::default());
            let registration = scheduler
                .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
                .unwrap();

            let (worker_ready_tx, worker_ready_rx) = std::sync::mpsc::channel();
            let (worker_tx, worker_rx) = std::sync::mpsc::channel();
            let worker_scheduler = Arc::clone(&scheduler);
            let worker_registration = registration.clone();
            let worker = thread::spawn(move || {
                worker_ready_tx.send(()).expect("worker ready");
                match worker_scheduler.take(&worker_registration) {
                    Err(RunQueueError::Closed) => {}
                    other => panic!("expected Closed, got {other:?}"),
                }
                worker_scheduler
                    .unregister_executor(&worker_registration)
                    .expect("unregister");
                worker_tx.send(()).expect("worker finished");
            });

            worker_ready_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker started");

            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while scheduler.waiter_count() != 1 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for executor to park"
                );
                thread::yield_now();
            }

            scheduler.close();

            worker_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker finished");
            worker.join().expect("join worker");

            let (lifecycle, expected, observed) = {
                let state = scheduler.queue.inner.state.lock();
                (
                    state.lifecycle,
                    state.close_waiters_expected,
                    state.closed_waiter_observations,
                )
            };
            assert_eq!(expected, 1, "executor was parked at close time");
            assert_eq!(observed, 1, "executor observed close");
            assert_eq!(lifecycle, super::QueueLifecycle::Closed);
            scheduler.wait_closed();
        }
    }

    #[test]
    fn controller_close_duplicate_and_stale_retirement() {
        let (kernel, _root) = bootstrap(12_555);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();

        let (worker_ready_tx, worker_ready_rx) = std::sync::mpsc::channel();
        let (worker_tx, worker_rx) = std::sync::mpsc::channel();
        let worker_scheduler = Arc::clone(&scheduler);
        let worker_registration = registration.clone();
        let worker = thread::spawn(move || {
            worker_ready_tx.send(()).expect("worker ready");
            match worker_scheduler.take(&worker_registration) {
                Err(RunQueueError::Closed) => {}
                other => panic!("expected Closed, got {other:?}"),
            }
            // First unregister discharges observation:
            worker_scheduler
                .unregister_executor(&worker_registration)
                .expect("unregister first time");
            // Second unregister should NOT double credit:
            let _ = worker_scheduler.unregister_executor(&worker_registration);
            worker_tx.send(()).expect("worker finished");
        });

        worker_ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker ready");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while scheduler.waiter_count() != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for executor to park"
            );
            thread::yield_now();
        }

        scheduler.close();

        worker_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker finished");
        worker.join().expect("join worker");

        let (lifecycle, expected, observed) = {
            let state = scheduler.queue.inner.state.lock();
            (
                state.lifecycle,
                state.close_waiters_expected,
                state.closed_waiter_observations,
            )
        };
        assert_eq!(expected, 1);
        assert_eq!(observed, 1, "duplicate unregister must not double credit");
        assert_eq!(lifecycle, super::QueueLifecycle::Closed);
        scheduler.wait_closed();
    }

    #[test]
    fn controller_close_negative_control_uncounted_worker_does_not_manufacture_obligation() {
        let (kernel, _root) = bootstrap(12_556);
        let scheduler = Arc::new(Scheduler::new(kernel));
        scheduler.close();

        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler
            .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
            .unwrap();

        // Calling unregister on an executor registered after close:
        scheduler.unregister_executor(&registration).unwrap();

        let (lifecycle, expected, observed) = {
            let state = scheduler.queue.inner.state.lock();
            (
                state.lifecycle,
                state.close_waiters_expected,
                state.closed_waiter_observations,
            )
        };
        assert_eq!(expected, 0);
        assert_eq!(observed, 0);
        assert_eq!(lifecycle, super::QueueLifecycle::Closed);
    }
    mod serial_host {
        use super::*;

        #[test]
        fn drain_work_double_release_is_fatal() {
            const CHILD: &str = "CARRICK_TEST_DRAIN_WORK_DOUBLE_RELEASE";
            if std::env::var_os(CHILD).is_some() {
                let work = super::super::DrainWork::default();
                work.retain();
                work.release();
                work.release();
                return;
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "kernel::scheduler::tests::serial_host::drain_work_double_release_is_fatal",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGABRT),
                "double release must be fatal: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("carrick fatal [kernel::run_queue]: drain work count underflow")
            );
        }

        struct ZoneRegion {
            _region: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        }

        impl ZoneRegion {
            fn new() -> Self {
                assert_eq!(carrick_el1_abi::get_el1_region_host_ptr(), 0);
                let region = carrick_test_support::TestEl1Region::zeroed();
                carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
                Self { _region: region }
            }
        }

        impl Drop for ZoneRegion {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(0);
            }
        }

        include!("scheduler/exit_drain_tests.rs");

        #[test]
        fn native_held_publication_never_prepares_a_host_continuation() {
            let region = carrick_test_support::TestEl1Region::zeroed();
            struct Restore(usize);
            impl Drop for Restore {
                fn drop(&mut self) {
                    crate::el1_delegation::clear_el1_region_host_ptr();
                    carrick_el1_abi::record_el1_region_host_ptr(self.0);
                }
            }
            let _restore = Restore(carrick_el1_abi::get_el1_region_host_ptr());
            carrick_el1_abi::record_el1_region_host_ptr(region.as_ptr() as usize);
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let (kernel, root) = bootstrap(12_480);
            publish(&root, 36);
            let scheduler = Scheduler::new(Arc::clone(&kernel));
            let record_id = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: root.thread().key().tid.raw() as u64,
                    serial: root.thread().key().serial.raw(),
                    mm: root.shared().mm().id().raw(),
                    file_table: 0,
                    generation: root.thread().execution_state().generation().unwrap().raw(),
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 2,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(record_id));
            let seq = zone.next_seq(record_id);
            zone.publish_park(record_id, seq);
            let record = zone.record_ref(record_id);
            assert_eq!(
                zone.claim_for_host(
                    record,
                    None,
                    carrick_sched_core::Handback::Woken,
                    &carrick_sched_core::ShortLockSpin,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &carrick_sched_core::OwedPasses::new()
                ),
                carrick_sched_core::HostClaim::Claimed
            );
            let calls = crate::kernel::Thread::prepare_zone_handback_calls();
            scheduler.publish_zone_handback(record);
            assert_eq!(
                zone.record(record_id).claim(),
                carrick_sched_core::Claim::Held { seq }
            );
            assert_eq!(crate::kernel::Thread::prepare_zone_handback_calls(), calls);
            assert_eq!(scheduler.queued_len(), 0);
            // Known-answer check: the observer covers even the defensive refusal.
            assert!(root.thread().prepare_zone_handback(record).is_none());
            assert_eq!(
                crate::kernel::Thread::prepare_zone_handback_calls(),
                calls + 1
            );
            zone.claim_for_host(
                record,
                None,
                carrick_sched_core::Handback::Cancelled,
                &carrick_sched_core::ShortLockSpin,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.free_record(record_id);
            scheduler.close();
        }

        /// #1134 (#1106): a guest service the zone hands back unplaced moves
        /// its held row to a host CPU queue. That row is new fairness demand
        /// on that CPU: the compute thread already running there must get a
        /// preemption deadline. The handback publication used to move the
        /// row without recomputing demand, so the running thread kept the
        /// CPU with no deadline and the host-queued sibling waited without
        /// bound (signed `el1_sched_host_woken_thread_preempts_a_compute_loop`
        /// wedges: compute `Running`, sibling host-queued, no deadline).
        #[test]
        fn an_unplaced_service_handback_is_fairness_demand() {
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let (kernel, root) = bootstrap(12_471);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            let peer = sibling(&kernel, &root, 12_472);
            peer.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 34);
            publish(&peer, 35);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            // The sibling's row is held for a guest service record, which the
            // zone hands back unplaced (no live slot would take it).
            let inner = &scheduler.queue.inner;
            let key = QueueKey {
                thread: peer.thread().key(),
                generation: peer.thread().execution_state().generation().unwrap(),
            };
            {
                let mut shard = inner.shard(key).lock();
                shard.queued.insert(key);
                shard.zone_held.insert(
                    key,
                    inner.retain_queued_row(crate::kernel::scheduler::QueueRow {
                        key,
                        thread: Arc::clone(peer.thread()),
                        closing_authorized: false,
                    }),
                );
            }
            let identity = carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.thread.tid.raw()).raw(),
                serial: key.thread.serial.raw(),
                mm: 0,
                file_table: 0,
                generation: key.generation.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let record = zone.record_ref(zone.alloc_host_runnable(identity).unwrap());
            scheduler.publish_zone_handback(record);
            assert_eq!(scheduler.scheduler_summary().host_queued, 1);
            assert!(
                scheduler.has_deadline(executor.id()),
                "a handed-back service row on the running thread's CPU is demand"
            );

            scheduler.settle_runnable(running).unwrap();
            let next = scheduler.take(&executor).unwrap();
            assert_eq!(next.thread_key(), peer.thread().key());
            scheduler.settle_exited(next).unwrap();
            scheduler.close();
        }

        /// #4125 (P3, the static Go stall; director ruling (a), 2026-12-15):
        /// a thread the guest schedules, queued on the zone slot of the CPU
        /// whose executor runs a host-loaded thread, is fairness demand on
        /// that CPU. The zone queue is that thread's authoritative run queue,
        /// so the running residency must get a preemption deadline. On main
        /// the preemption driver counts only host-queued rows: the zone-queued
        /// thread waits without bound (soft A64 static Go: a ring member
        /// queued behind the host-loaded leader until the 90 s SIGTERM).
        #[test]
        fn a_zone_queued_thread_is_fairness_demand_on_its_cpu() {
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
            let (kernel, root) = bootstrap(12_491);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            let peer = sibling(&kernel, &root, 12_492);
            peer.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 36);
            publish(&peer, 37);
            // The guest maps the peer's affinity: EL1 can place it.
            let control = peer.thread().control_slot();
            // SAFETY: this exact live control is mapped directly in the host
            // fixture.
            unsafe {
                control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
                    core::ptr::from_ref(control).expose_provenance() as u64,
                ));
            }
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            crate::el1_zone::with_test_zone(zone, || {
                scheduler.make_runnable(peer.thread().key()).unwrap();
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "the guest schedules the peer: it waits on slot 0's zone queue"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "a zone-queued thread on the running thread's CPU is demand"
            );
            drop(running);
            scheduler.close();
        }

        /// #4141, the native-placement edge (the static Go stall): a ring
        /// member's `nanosleep` is a native timed park whose deadline custody
        /// moved to the carrier's deadline driver when its slot left EL1 to
        /// load the host leader. The driver's production expiry
        /// (`expire_native_timers`) places the member on the live slot's zone
        /// queue. That placement is demand on the slot's CPU: the carrier's
        /// one handback publisher has the scheduler recompute, so the leader's
        /// residency gets a preemption deadline at once, not at the next host
        /// event. On main the placement on a live slot told the host nothing.
        #[test]
        fn a_native_timer_expiry_onto_a_live_slot_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::OwedPasses;
            const MM: u64 = 0x4141_0000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            // The ring member parks natively in `nanosleep` on slot 0.
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_41,
                    serial: 41_410,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            let seq = zone.next_seq(member);
            {
                let guard = zone
                    .lock(
                        carrick_sched_core::ZoneTables::bucket_of(MM, 0x4400),
                        &crate::el1_zone::HostLockWait,
                    )
                    .unwrap();
                zone.arm_timer_result(slot, member, seq, carrick_guest_arch::NativeReturnWord(0))
                    .unwrap();
                zone.enqueue(&guard, member, seq, MM, 0x4400, u32::MAX, 0)
                    .unwrap();
            }
            zone.set_deadline(member, 100);
            zone.publish_park(member, seq);
            // Slot 0 leaves EL1 to load the host leader: the member's timer
            // moves to the carrier's deadline driver, and the executor keeps
            // driving the slot.
            zone.leave_guest(slot, &crate::el1_zone::HostLockWait, &OwedPasses::new());
            assert!(zone.take_foreign_timer(slot).unwrap().native);
            assert!(zone.reset_slot(slot));
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            assert!(zone.slot(slot).is_live());

            let (kernel, root) = bootstrap(14_141);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 41);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            let publisher =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    // Before its deadline the member is not runnable: no demand.
                    crate::el1_zone::expire_native_timers(
                        zone,
                        carrick_sched_core::CounterTick::new(99),
                    );
                    assert_eq!(zone.slot(slot).queued(), 0);
                    assert!(!scheduler.has_deadline(executor.id()), "uncontended");
                    // The deadline driver's production expiry.
                    crate::el1_zone::expire_native_timers(
                        zone,
                        carrick_sched_core::CounterTick::new(100),
                    );
                });
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "the expired member waits on live slot 0's zone queue"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "the member's placement on the leader's live slot is demand on its CPU"
            );
            drop(running);
            scheduler.close();
        }

        /// #4141, the host object-wake edge: a ring member parked on an
        /// object wait queue (a pipe or epoll wait in the ring) is woken by a
        /// host notification. The production completion
        /// (`el1_zone::complete_object_wake`) hands the native waiter to its
        /// native route, which places it on the live slot whose executor runs
        /// the host-loaded leader (`deliver_placement`). That queueing is
        /// demand on the slot's CPU: the leader's residency gets a deadline
        /// at once.
        #[test]
        fn a_host_object_wake_queueing_a_ring_member_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::OwedPasses;
            use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
            const MM: u64 = 0x4141_1000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            let completion =
                |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                    '_,
                    carrick_el1_abi::Aarch64ParkedContext,
                >| crate::el1_zone::complete_object_wake(owned.zone(), owned);
            let key = ObjectWaitKey::new(3, 41).unwrap();
            zone.bind_object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &completion)
                .unwrap();
            let ticket = zone
                .admit_object_notification(key, &crate::el1_zone::HostLockWait, &completion)
                .unwrap();
            // The ring member parks on the object in the ring.
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_42,
                    serial: 41_420,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            {
                let guard = zone
                    .object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &completion)
                    .unwrap();
                guard
                    .park(
                        guard.snapshot(),
                        member,
                        OperationToken::new(441, 41).unwrap(),
                    )
                    .unwrap();
            }

            let (kernel, root) = bootstrap(14_142);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 42);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");
            let publisher =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    // The host leader's write notifies the object.
                    ticket.publish(carrick_sched_core::Waker::Host, &completion);
                });
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "the woken member waits on live slot 0's zone queue"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "the host wake's queueing on the leader's live slot is demand on its CPU"
            );
            drop(running);
            scheduler.close();
        }

        /// #4142 review P0-3, the direct host object-wake placement: as
        /// [`a_host_object_wake_queueing_a_ring_member_is_fairness_demand_on_its_cpu`],
        /// with the slot in the guest (`enter_guest`). The host wake then
        /// places the parked member straight onto the running slot's zone
        /// queue inside the drain (`Placement::Placed`), never handing it
        /// back, so `deliver_placement` never runs. That placement is demand
        /// on the slot's CPU too: `complete_object_wake` must publish it, and
        /// the leader's residency gets its deadline at once.
        #[test]
        fn a_host_object_wake_placing_on_a_running_slot_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::OwedPasses;
            use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
            const MM: u64 = 0x4141_1000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            // The slot's vCPU runs in the guest with the member's open
            // address space: a host wake places the member directly.
            let space = zone.spaces.publish_closed(MM, 0x1000, 0x1000).unwrap();
            zone.spaces.open(space);
            zone.enter_guest(slot);
            let completion =
                |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                    '_,
                    carrick_el1_abi::Aarch64ParkedContext,
                >| crate::el1_zone::complete_object_wake(owned.zone(), owned);
            let key = ObjectWaitKey::new(3, 43).unwrap();
            zone.bind_object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &completion)
                .unwrap();
            let ticket = zone
                .admit_object_notification(key, &crate::el1_zone::HostLockWait, &completion)
                .unwrap();
            // The ring member parks on the object in the ring.
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_42,
                    serial: 41_420,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            {
                let guard = zone
                    .object_wait_with_completion(key, &crate::el1_zone::HostLockWait, &completion)
                    .unwrap();
                guard
                    .park(
                        guard.snapshot(),
                        member,
                        OperationToken::new(441, 41).unwrap(),
                    )
                    .unwrap();
            }

            let (kernel, root) = bootstrap(14_143);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 43);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");
            let inner =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            let demand_events = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let publisher: crate::el1_zone::HandbackPublisher = {
                let demand_events = Arc::clone(&demand_events);
                Arc::new(move |event| {
                    if matches!(event, crate::el1_zone::HandbackEvent::ZoneDemandChanged) {
                        demand_events.fetch_add(1, Ordering::AcqRel);
                    }
                    inner(event);
                })
            };
            crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    // The host leader's write notifies the object.
                    ticket.publish(carrick_sched_core::Waker::Host, &completion);
                });
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "the woken member was placed straight onto running slot 0's zone queue"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert_eq!(
                demand_events.load(Ordering::Acquire),
                1,
                "the direct placement published its demand once"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "a direct host placement on the leader's running slot is demand on its CPU"
            );
            drop(running);
            scheduler.close();
        }

        /// #4142: the shared handback publisher keeps each carrier's
        /// native-deadline edge without poking executor control. HVF's driver
        /// (`CarrierDeadlineNotice::WhileSchedulerLive`) is notified only
        /// while its scheduler is live; the soft A64 seat's driver
        /// (`Unconditional`) is notified even with no live scheduler. Neither
        /// pokes executor control, and every other event leaves both untouched.
        #[test]
        fn handback_publisher_keeps_each_carriers_native_deadline_edge() {
            use crate::el1_zone::{
                CarrierDeadlineNotice, HandbackEvent, carrier_handback_publisher,
            };
            use std::sync::atomic::AtomicUsize;
            let counter = || {
                let count = Arc::new(AtomicUsize::new(0));
                let notify: Arc<dyn Fn() + Send + Sync> = {
                    let count = Arc::clone(&count);
                    Arc::new(move || {
                        count.fetch_add(1, Ordering::AcqRel);
                    })
                };
                (count, notify)
            };
            let (kernel, _root) = bootstrap(14_145);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let epoch = |scheduler: &Scheduler| scheduler.scheduler_summary().control_epoch;

            // HVF: notified while live, never a poke.
            let (hvf, notify) = counter();
            let publisher = carrier_handback_publisher(
                Arc::downgrade(&scheduler),
                Some(CarrierDeadlineNotice::WhileSchedulerLive(notify)),
                None,
            );
            let before = epoch(&scheduler);
            publisher(HandbackEvent::NativeDeadlineChanged);
            assert_eq!(
                hvf.load(Ordering::Acquire),
                1,
                "a live HVF driver is notified"
            );
            assert_eq!(
                epoch(&scheduler),
                before,
                "HVF never pokes executor control"
            );
            publisher(HandbackEvent::ZoneDemandChanged);
            assert_eq!(
                hvf.load(Ordering::Acquire),
                1,
                "only a moved deadline notifies"
            );

            // Soft A64: notified unconditionally, never pokes executor control.
            let (soft, notify) = counter();
            let publisher = carrier_handback_publisher(
                Arc::downgrade(&scheduler),
                Some(CarrierDeadlineNotice::Unconditional(notify)),
                None,
            );
            let before = epoch(&scheduler);
            publisher(HandbackEvent::NativeDeadlineChanged);
            assert_eq!(
                soft.load(Ordering::Acquire),
                1,
                "the soft seat's driver is notified"
            );
            assert_eq!(
                epoch(&scheduler),
                before,
                "the soft seat never pokes executor control on NativeDeadlineChanged"
            );

            // Soft A64 with no scheduler registered: still notified.
            let (unbound, notify) = counter();
            let publisher = carrier_handback_publisher(
                std::sync::Weak::new(),
                Some(CarrierDeadlineNotice::Unconditional(notify)),
                None,
            );
            publisher(HandbackEvent::NativeDeadlineChanged);
            assert_eq!(
                unbound.load(Ordering::Acquire),
                1,
                "a soft seat with no scheduler still reaches its driver"
            );

            // HVF after its scheduler retired: never notified.
            let (retired, notify) = counter();
            let publisher = carrier_handback_publisher(
                Arc::downgrade(&scheduler),
                Some(CarrierDeadlineNotice::WhileSchedulerLive(notify)),
                None,
            );
            scheduler.close();
            drop(scheduler);
            publisher(HandbackEvent::NativeDeadlineChanged);
            assert_eq!(
                retired.load(Ordering::Acquire),
                0,
                "a retired scheduler's HVF driver is never notified"
            );
        }

        /// #4142: transferring a native timed park to the carrier deadline
        /// driver (`HandbackEvent::NativeDeadlineChanged`, emitted by
        /// `hand_back_foreign_timer` inside `settle_idle_exit`) must wake the
        /// deadline driver without poking executor control or kicking a live
        /// guest-idle executor. Poking control while `idle_wait` is still live
        /// on the exiting worker's stack self-kicked slot 0 on every
        /// `nanosleep(20us)` handback.
        #[test]
        fn native_deadline_changed_never_pokes_control_or_kicks_idle_executor() {
            use crate::el1_zone::{
                CarrierDeadlineNotice, HandbackEvent, carrier_handback_publisher,
            };
            use std::sync::atomic::AtomicUsize;

            let (kernel, _root) = bootstrap(14_149);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let idle_kick = Arc::new(super::GuestIdleKick::default());
            let _executor = scheduler
                .register_executor_bound(
                    Arc::clone(&idle_kick) as Arc<dyn ExecutorKick>,
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            let count = Arc::new(AtomicUsize::new(0));
            let notify: Arc<dyn Fn() + Send + Sync> = {
                let count = Arc::clone(&count);
                Arc::new(move || {
                    count.fetch_add(1, Ordering::AcqRel);
                })
            };
            let publisher = carrier_handback_publisher(
                Arc::downgrade(&scheduler),
                Some(CarrierDeadlineNotice::Unconditional(notify)),
                None,
            );
            let before = scheduler.scheduler_summary().control_epoch;
            publisher(HandbackEvent::NativeDeadlineChanged);
            assert_eq!(
                count.load(Ordering::Acquire),
                1,
                "the soft A64 deadline driver must still be notified"
            );
            assert_eq!(
                scheduler.scheduler_summary().control_epoch,
                before,
                "NativeDeadlineChanged must never poke executor control"
            );
            assert_eq!(
                idle_kick.idle_wakes.load(Ordering::SeqCst),
                0,
                "NativeDeadlineChanged must never self-kick a live guest-idle executor"
            );
            scheduler.close();
        }

        /// #4142: `Scheduler::refresh_fairness_slice_for_signal` re-anchors a
        /// pure-`FAIRNESS` residency after an EL1 signal-delivery or
        /// `rt_sigreturn` bounce (advancing `ticket` so stale requests are
        /// rejected, clearing `need_resched`, re-arming the fairness deadline,
        /// and bounding refreshes at `MAX_SIGNAL_SLICE_REFRESHES`), while
        /// refusing any non-`FAIRNESS` preemption reason (`SIGNAL`, `CONTROL`)
        /// without mutating state.
        #[test]
        fn signal_slice_refresh_reanchors_pure_fairness_and_caps_refreshes() {
            use super::RecordingKick;
            use crate::kernel::scheduler::{
                DeliveryOutcome, ManualClock, MonotonicClock, PreemptionReasons,
            };
            use std::time::{Duration, Instant};

            let clock = Arc::new(ManualClock::new(Instant::now()));
            let (kernel, root) = bootstrap(14_150);
            publish(&root, 50);
            let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
                Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            ));
            scheduler
                .attach_preemption_driver()
                .expect("attach preemption driver");
            let reg = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .expect("register executor");
            let exec_id = reg.id();
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            scheduler
                .make_runnable(root.thread().key())
                .expect("make root runnable");
            let running = scheduler.take(&reg).expect("claim root");
            let quantum = scheduler
                .binding_residency(exec_id)
                .expect("residency")
                .budget
                .quantum();
            // Arm a fairness deadline, advance past the quantum, and fire it.
            {
                let mut preemption = scheduler.preemption.lock();
                let due = clock.now() + quantum;
                preemption.schedule_deadline(exec_id, due, PreemptionReasons::FAIRNESS);
            }
            clock.advance(quantum + Duration::from_millis(1));
            let due_requests = scheduler.preemption.lock().poll_due_requests();
            assert_eq!(due_requests.len(), 1);
            let stale_req = due_requests[0];
            assert_eq!(
                scheduler.deliver_preemption(stale_req),
                DeliveryOutcome::Delivered
            );
            need_resched.store(true, Ordering::Release);
            assert!(need_resched.load(Ordering::Acquire));

            // Negative control: a concurrent `CONTROL` reason alongside
            // `FAIRNESS` must refuse the refresh and leave state untouched.
            scheduler
                .preemption
                .lock()
                .add_preemption_reason(exec_id, PreemptionReasons::CONTROL);
            assert!(
                !scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "non-FAIRNESS reason must refuse signal slice refresh"
            );
            assert!(need_resched.load(Ordering::Acquire));
            scheduler
                .preemption
                .lock()
                .clear_preemption_reason(exec_id, PreemptionReasons::CONTROL);

            // Refresh #1 (signal delivery) succeeds: clears need_resched,
            // advances ticket (rejecting stale_req), and re-arms a fresh deadline.
            assert!(
                scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "first pure-FAIRNESS signal slice refresh must succeed"
            );
            assert!(!need_resched.load(Ordering::Acquire));
            assert_eq!(
                scheduler.deliver_preemption(stale_req),
                DeliveryOutcome::Stale,
                "stale request from pre-refresh ticket must be refused"
            );
            assert!(
                scheduler.preemption.lock().deadline_for(exec_id).is_some(),
                "refresh must re-arm a fresh fairness deadline"
            );

            // Fire the refreshed deadline and take Refresh #2 (`rt_sigreturn`).
            clock.advance(quantum + Duration::from_millis(1));
            let due2 = scheduler.preemption.lock().poll_due_requests();
            assert_eq!(due2.len(), 1);
            assert_eq!(
                scheduler.deliver_preemption(due2[0]),
                DeliveryOutcome::Delivered
            );
            need_resched.store(true, Ordering::Release);
            assert!(
                scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "second pure-FAIRNESS signal slice refresh must succeed"
            );
            assert!(!need_resched.load(Ordering::Acquire));

            // Fire again: Refresh #3 exceeds `MAX_SIGNAL_SLICE_REFRESHES` (2)
            // and must be refused so a guest cannot starve siblings forever.
            clock.advance(quantum + Duration::from_millis(1));
            let due3 = scheduler.preemption.lock().poll_due_requests();
            assert_eq!(due3.len(), 1);
            assert_eq!(
                scheduler.deliver_preemption(due3[0]),
                DeliveryOutcome::Delivered
            );
            need_resched.store(true, Ordering::Release);
            assert!(
                !scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "third refresh on one residency must be refused to prevent starvation"
            );
            assert!(need_resched.load(Ordering::Acquire));

            drop(running);
            scheduler.detach_preemption_driver();
            scheduler.close();
        }

        /// #4142: `should_preempt` fires when `elapsed >= quantum` even before
        /// the preemption timer thread posts `PreemptionReasons::FAIRNESS`
        /// (`r.reasons == PreemptionReasons::empty()`). `refresh_fairness_slice_for_signal`
        /// must re-anchor that elapsed-quantum fairness bounce, while refusing
        /// an unexpired empty-reason residency and any non-`FAIRNESS` reason
        /// (`CONTROL`, `SIGNAL`) with zero state mutation.
        #[test]
        fn signal_slice_refresh_reanchors_elapsed_quantum_without_posted_fairness_reason() {
            use super::RecordingKick;
            use crate::kernel::scheduler::{ManualClock, MonotonicClock, PreemptionReasons};
            use std::time::{Duration, Instant};

            let clock = Arc::new(ManualClock::new(Instant::now()));
            let (kernel, root) = bootstrap(14_151);
            publish(&root, 51);
            let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
                Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            ));
            scheduler
                .attach_preemption_driver()
                .expect("attach preemption driver");
            let reg = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .expect("register executor");
            let exec_id = reg.id();
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            scheduler
                .make_runnable(root.thread().key())
                .expect("make root runnable");
            let running = scheduler.take(&reg).expect("claim root");
            let quantum = scheduler
                .binding_residency(exec_id)
                .expect("residency")
                .budget
                .quantum();

            // Negative control 1: unexpired residency with empty reasons must
            // refuse refresh without mutating ticket or refresh count.
            let initial_ticket = scheduler
                .binding_residency(exec_id)
                .expect("residency")
                .ticket;
            assert!(
                !scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "unexpired empty-reason residency must refuse signal slice refresh"
            );
            assert_eq!(
                scheduler
                    .binding_residency(exec_id)
                    .expect("residency")
                    .ticket,
                initial_ticket,
                "refused refresh must leave residency ticket unchanged"
            );

            // Advance past quantum WITHOUT posting PreemptionReasons::FAIRNESS.
            clock.advance(quantum + Duration::from_millis(1));
            assert!(
                scheduler
                    .preemption
                    .lock()
                    .should_preempt(&running.binding, 1),
                "elapsed >= quantum must trigger should_preempt even with empty reasons"
            );

            // Negative control 2: elapsed quantum with a non-FAIRNESS reason
            // (`SIGNAL`) must still refuse and leave ticket untouched.
            scheduler
                .preemption
                .lock()
                .add_preemption_reason(exec_id, PreemptionReasons::SIGNAL);
            assert!(
                !scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "non-FAIRNESS reason must refuse even when quantum elapsed"
            );
            assert_eq!(
                scheduler
                    .binding_residency(exec_id)
                    .expect("residency")
                    .ticket,
                initial_ticket
            );
            scheduler
                .preemption
                .lock()
                .clear_preemption_reason(exec_id, PreemptionReasons::SIGNAL);

            // Positive case: elapsed quantum with empty reasons refreshes the
            // fairness slice and clears should_preempt.
            need_resched.store(true, Ordering::Release);
            assert!(
                scheduler.refresh_fairness_slice_for_signal(&running, &need_resched),
                "elapsed-quantum residency with empty reasons must refresh fairness slice"
            );
            assert!(!need_resched.load(Ordering::Acquire));
            assert!(
                !scheduler
                    .preemption
                    .lock()
                    .should_preempt(&running.binding, 1),
                "refreshed fairness slice must clear elapsed should_preempt"
            );
            assert_ne!(
                scheduler
                    .binding_residency(exec_id)
                    .expect("residency")
                    .ticket,
                initial_ticket
            );

            drop(running);
            scheduler.detach_preemption_driver();
            scheduler.close();
        }

        /// #4142 review P0-4: a demand observation that read no demand, and
        /// applies only after a newer observation armed the leader's
        /// deadline for a zone-queued member, must not cancel that deadline.
        /// The interleaving is driven through the production observe and
        /// apply halves of `recompute_demand_state`.
        #[test]
        fn a_stale_demand_observation_never_erases_a_newer_deadline() {
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
            let (kernel, root) = bootstrap(14_146);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            let peer = sibling(&kernel, &root, 14_147);
            peer.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 46);
            publish(&peer, 47);
            let control = peer.thread().control_slot();
            // SAFETY: this exact live control is mapped directly in the host
            // fixture.
            unsafe {
                control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
                    core::ptr::from_ref(control).expose_provenance() as u64,
                ));
            }
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            crate::el1_zone::with_test_zone(zone, || {
                // A recompute observes no demand and pauses before applying.
                let stale = crate::kernel::scheduler::observe_demand(
                    scheduler.kernel(),
                    &scheduler.queue.inner,
                    &scheduler.preemption,
                )
                .expect("a running residency");
                // The member is queued on the leader's slot; its placement's
                // recompute arms the leader's deadline.
                scheduler.make_runnable(peer.thread().key()).unwrap();
                assert_eq!(zone.slot(slot).queued(), 1);
                assert!(
                    scheduler.has_deadline(executor.id()),
                    "the newer observation armed the deadline"
                );
                // The stale observation resumes: it must not cancel it.
                crate::kernel::scheduler::apply_demand(
                    stale,
                    &scheduler.preemption,
                    &scheduler.preemption_condvar,
                );
                assert!(
                    scheduler.has_deadline(executor.id()),
                    "a stale no-demand observation erased a newer deadline"
                );
            });
            drop(running);
            scheduler.close();
        }

        /// #4142 review P0-2, one lane: on x86 CPL0 there is no
        /// process-global zone; the guest schedules ring members on the
        /// carrier-scoped zone the kernel's IPC owner binds. A member queued
        /// on CPU 0's slot there is demand on CPU 0 exactly as on ARM: the
        /// one neutral read (`el1_zone::zone_demand_on_cpu`) finds it, the
        /// running leader's residency gets its fairness deadline, and the
        /// preemption query sees it.
        #[test]
        fn a_carrier_zone_queued_member_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::{
                CarrierZoneWake, OwedPasses, ParkedContextWords, SlotId as ZoneSlot, ZoneTables,
            };
            struct Carrier(carrick_test_support::ZeroedBox<ZoneTables<ParkedContextWords>>);
            impl CarrierZoneWake<ParkedContextWords> for Carrier {
                fn zone(&self) -> &ZoneTables<ParkedContextWords> {
                    &self.0
                }
                fn resched(&self, _: ZoneSlot) {}
                fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                    None
                }
            }
            const MM: u64 = 0x4142_2000;
            // SAFETY: all-zero is the valid empty zone.
            let carrier = Arc::new(Carrier(unsafe {
                carrick_test_support::ZeroedBox::new_zeroed()
            }));
            let zone = carrier.zone();
            let slot = ZoneSlot::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            let member = zone
                .alloc_record(carrick_sched_core::ThreadIdentity {
                    tid: 41_48,
                    serial: 41_480,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            assert!(
                zone.requeue_preempted(slot, member, &OwedPasses::new())
                    .is_queued()
            );

            let (kernel, root) = bootstrap(14_148);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 48);
            let owner = Arc::new(crate::el1_ipc::HostIpc::new(1 << 20).unwrap());
            assert!(
                owner
                    .bind_carrier_zone(
                        Arc::clone(&carrier) as Arc<dyn CarrierZoneWake<ParkedContextWords>>
                    )
                    .is_ok()
            );
            kernel.install_ipc_for_test(owner);
            assert!(
                crate::el1_zone::zone().is_none(),
                "the CPL0 shape: no process-global zone"
            );
            assert_eq!(crate::el1_zone::zone_demand_on_cpu(&kernel, 0), 1);
            assert_eq!(crate::el1_zone::zone_demand_on_cpu(&kernel, 1), 0);

            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            scheduler.recompute_demand();
            assert!(
                scheduler.has_deadline(executor.id()),
                "a member queued on the CPL0 carrier zone is demand on its CPU"
            );
            drop(running);
            scheduler.close();
        }

        /// #4142 review P0-2: the `el1_delegation` host-work boundary
        /// (`settle_host_work_boundary` -> `deliver_boundary_wakes`) on a
        /// CPL0 carrier zone (no process-global ARM zone and no process-global
        /// handback publisher) notifies THIS kernel's preemption-driven
        /// scheduler when a member is queued on the carrier zone, arming the
        /// running leader's fairness deadline. With no queued member, the
        /// boundary leaves the leader uncontended.
        #[test]
        fn a_carrier_zone_boundary_notice_arms_fairness_deadline() {
            use carrick_sched_core::{
                CarrierZoneWake, OwedPasses, ParkedContextWords, SlotId as ZoneSlot, ZoneTables,
            };
            struct Carrier(carrick_test_support::ZeroedBox<ZoneTables<ParkedContextWords>>);
            impl CarrierZoneWake<ParkedContextWords> for Carrier {
                fn zone(&self) -> &ZoneTables<ParkedContextWords> {
                    &self.0
                }
                fn resched(&self, _: ZoneSlot) {}
                fn take_undelivered(&self) -> Option<carrick_sched_core::WakeUndelivered> {
                    None
                }
            }
            const MM: u64 = 0x4142_2100;
            // SAFETY: all-zero is the valid empty zone.
            let carrier = Arc::new(Carrier(unsafe {
                carrick_test_support::ZeroedBox::new_zeroed()
            }));
            let zone = carrier.zone();
            let slot = ZoneSlot::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());

            let (kernel, root) = bootstrap(14_149);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 49);
            let owner = Arc::new(crate::el1_ipc::HostIpc::new(1 << 20).unwrap());
            assert!(
                owner
                    .bind_carrier_zone(
                        Arc::clone(&carrier) as Arc<dyn CarrierZoneWake<ParkedContextWords>>
                    )
                    .is_ok()
            );
            kernel.install_ipc_for_test(owner);
            assert!(
                crate::el1_zone::zone().is_none(),
                "the CPL0 shape: no process-global zone"
            );

            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            scheduler
                .attach_preemption_driver()
                .expect("attach preemption driver");
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            // Negative case: settling a host-work boundary while the carrier
            // zone is empty must leave the running leader without a deadline.
            crate::el1_delegation::settle_host_work_boundary(&kernel, true, None);
            assert!(
                !scheduler.has_deadline(executor.id()),
                "an empty carrier zone boundary must not arm a fairness deadline"
            );

            // Positive case: queue a ring member on slot 0 and settle the
            // WORK_PORT boundary through `settle_host_work_boundary`.
            let member = zone
                .alloc_record(carrick_sched_core::ThreadIdentity {
                    tid: 41_49,
                    serial: 41_490,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            assert!(
                zone.requeue_preempted(slot, member, &OwedPasses::new())
                    .is_queued()
            );
            crate::el1_delegation::settle_host_work_boundary(&kernel, true, None);
            assert!(
                scheduler.has_deadline(executor.id()),
                "the CPL0 host-work boundary must arm fairness demand on this kernel's scheduler"
            );

            // Detaching the driver must unlink this scheduler from the kernel.
            scheduler.detach_preemption_driver();
            drop(running);
            scheduler.close();
        }

        /// #4142 review P0: host fairness for host-loaded slots belongs to a
        /// running preemption driver's own thread alone, through the
        /// production `PreemptionDriver`. A driver with no thread (what
        /// `CARRICK_FAIR_PREEMPTION=0` does) and a carrier handback publisher
        /// leave the zone unchanged; a closed scheduler's driver thread is
        /// refused its claim; stopping a running driver (`Scheduler::close`,
        /// the one public stop) retires its claim at once, before the thread
        /// is joined; and neither another scheduler's driverless detach nor a
        /// superseded driver's shutdown clears the newest owner's bit.
        #[test]
        fn host_fairness_is_owned_by_a_running_driver_thread_alone() {
            use carrick_sched_core::OwedPasses;
            const MM: u64 = 0x4142_3000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            let bit = || zone.slot_host_fairness_owner(slot);
            let peer_bit = || zone.slot_host_fairness_owner(carrick_el1_abi::SlotId::new(1));
            // The driver claims on its own thread: publish the zone process-wide
            // (as a carrier does), not through this thread's test zone.
            let _guest_scheduler = crate::el1_zone::GuestSchedulerScope::enable(true);
            assert!(crate::el1_zone::zone().is_some_and(|seen| std::ptr::eq(seen, zone)));
            {
                let (kernel, _root) = bootstrap(14_144);
                let owner = Arc::new(Scheduler::new(Arc::clone(&kernel)));
                let foreign = Arc::new(Scheduler::new(Arc::clone(&kernel)));

                let _publisher =
                    crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&owner), None, None);
                assert!(
                    !bit(),
                    "a carrier handback publisher does not take fairness"
                );

                // A driver with no thread attaches and claims nothing.
                let mut threadless =
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&owner), false).unwrap();
                assert!(owner.is_preemption_driver_attached());
                assert!(
                    !bit(),
                    "a driver with no running thread leaves EL1's slice clock"
                );
                threadless.shutdown();
                assert!(!bit());

                // A running driver thread claims fairness itself; the one
                // public stop (`close`) retires it at once.
                let closing = Arc::new(Scheduler::new(Arc::clone(&kernel)));
                let mut running =
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&closing), true)
                        .unwrap();
                assert!(running.is_enabled());
                assert!(bit(), "the running driver's thread owns host fairness");
                assert!(peer_bit(), "the claim covers the non-admission slot");
                closing.close();
                assert!(
                    !bit(),
                    "stopping a running driver retires its claim before the thread is joined"
                );
                assert!(!peer_bit(), "retirement hands back the non-admission slot");
                running.shutdown();
                assert!(!bit());

                // Joining and detaching releases the attachment, but the
                // scheduler's closed run queue still cannot serve fairness.
                assert!(matches!(
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&closing), true),
                    Err(crate::kernel::PreemptionDriverError::SchedulerClosed)
                ));
                assert!(
                    !bit(),
                    "a detached, closed scheduler must still refuse fairness"
                );
                assert!(!closing.is_preemption_driver_attached());

                // A scheduler closed before its driver ran: the driver thread
                // runs, is refused the claim, and the zone stays unchanged.
                let closed = Arc::new(Scheduler::new(Arc::clone(&kernel)));
                closed.close();
                assert!(matches!(
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&closed), true),
                    Err(crate::kernel::PreemptionDriverError::SchedulerClosed)
                ));
                assert!(
                    !bit(),
                    "a closed scheduler's driver thread must be refused host fairness"
                );
                assert!(!closed.is_preemption_driver_attached());
                assert!(!bit());

                let mut claim =
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&owner), true).unwrap();
                assert!(bit());

                // A separate kernel's scheduler can see this process-wide
                // zone, but stopping it must not retire the owner's grant.
                let (foreign_kernel, _foreign_root) = bootstrap(14_146);
                let foreign_ledger = Arc::new(Scheduler::new(foreign_kernel));
                assert!(matches!(
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&foreign_ledger), true,),
                    Err(crate::kernel::PreemptionDriverError::FairnessZoneClaimed)
                ));
                assert!(
                    !foreign_ledger.is_preemption_driver_attached(),
                    "the refused driver's worker must be joined and detached"
                );
                assert_eq!(
                    Arc::strong_count(&foreign_ledger),
                    1,
                    "the refused worker must release its scheduler before start returns"
                );
                assert!(
                    bit() && peer_bit(),
                    "a foreign kernel must not retire the live zone's grant"
                );

                let mut driverless =
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&foreign), false)
                        .unwrap();
                driverless.shutdown();
                assert!(
                    bit(),
                    "another scheduler's detach must not clear the owner's claim"
                );

                let mut newer =
                    crate::kernel::PreemptionDriver::start_with(Arc::clone(&foreign), true)
                        .unwrap();
                assert!(bit());
                claim.shutdown();
                assert!(
                    bit(),
                    "a superseded driver's shutdown must not clear the newer owner's bit"
                );
                newer.shutdown();
                assert!(
                    !bit(),
                    "the newest driver's shutdown hands fairness back to EL1"
                );
            }
        }

        #[test]
        fn host_fairness_retires_when_the_driver_thread_unwinds() {
            use super::super::preemption;
            use std::time::Instant;
            #[derive(Debug)]
            struct FailOnDriverClock;

            impl preemption::MonotonicClock for FailOnDriverClock {
                fn now(&self) -> Instant {
                    if std::thread::current().name() == Some("carrick-preemption-driver") {
                        let zone = crate::el1_zone::zone().unwrap();
                        assert!(zone.slot_host_fairness_owner(carrick_el1_abi::SlotId::new(0)));
                        panic!("driver clock failed");
                    }
                    Instant::now()
                }
            }

            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            let _guest_scheduler = crate::el1_zone::GuestSchedulerScope::enable(true);
            let (kernel, _root) = bootstrap(14_145);
            let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
                kernel,
                Arc::new(GuestCpuPolicy::new(1)),
                Arc::new(FailOnDriverClock),
            ));
            let mut driver =
                crate::kernel::PreemptionDriver::start_with(Arc::clone(&scheduler), true).unwrap();
            let panic = driver
                .join_worker_for_test()
                .expect_err("clock unwinds the driver");
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"driver clock failed"));
            assert!(scheduler.is_preemption_driver_attached());
            assert!(
                !zone.slot_host_fairness_owner(slot),
                "the driver thread must hand fairness back before its handle shuts down"
            );
        }

        /// #4141, the EL1-wake doorbell boundary: a ring `clone` or EL1 wake on
        /// a host-loaded slot queues a native member onto that slot (`queued_own`)
        /// and rings the slot's `pending_host_work` doorbell without arming the
        /// slot's virtual timer (`deliver_wake_effects`). Settling that host
        /// boundary (`settle_el1_boundary` -> `deliver_boundary_wakes`) must
        /// trigger a demand recompute so the running host-loaded residency gets
        /// a fairness deadline at once.
        #[test]
        fn an_el1_wake_doorbell_boundary_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::OwedPasses;
            const MM: u64 = 0x4141_2000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());

            let (kernel, root) = bootstrap(14_143);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 43);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            // EL1 queues a native member onto slot 0 and rings the slot's
            // host-work doorbell (as `clone` / `deliver_wake_effects` does).
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_43,
                    serial: 41_430,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            assert!(
                zone.requeue_preempted(slot, member, &OwedPasses::new())
                    .is_queued()
            );
            carrick_el1_abi::mark_pending_host_work(0);

            let publisher =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    let _ = crate::el1_delegation::settle_el1_boundary(0, &kernel);
                });
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "the EL1-queued member waits on live slot 0's zone queue"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "settling the EL1 wake doorbell must arm fairness demand on the leader's CPU"
            );
            drop(running);
            scheduler.close();
        }

        /// #4141, the stopped-slot load edge: `Scheduler::take` runs before
        /// `publish_stopped_zone_slot` binds the slot's CPU (`drive_and_publish`)
        /// and clears any prior EL1 slice timer (`reset_slot`). When the slot
        /// already holds queued work (or `drive_and_publish` drains a held record
        /// onto it), `publish_stopped_zone_slot` must raise a demand recompute so
        /// the newly loaded residency gets a fairness deadline.
        #[test]
        fn a_stopped_slot_load_with_zone_queued_work_is_fairness_demand_on_its_cpu() {
            use crate::dispatch::carrier_loop::{
                StoppedSlotBackend, StoppedSlotLoad, ZoneSlotDriver, publish_stopped_zone_slot,
            };
            use carrick_sched_core::OwedPasses;

            struct NoopStoppedBackend;
            impl StoppedSlotBackend for NoopStoppedBackend {
                type Error = &'static str;
                fn reschedule_target(&mut self) -> Result<u64, Self::Error> {
                    Ok(1)
                }
                fn prepare_driver(
                    &mut self,
                    _slot: carrick_el1_abi::SlotId,
                    _driver: ZoneSlotDriver,
                ) -> Result<(), Self::Error> {
                    Ok(())
                }
            }

            const MM: u64 = 0x4141_3000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            // Slot 0 holds a queued native member while unbound (`bound_cpu = None`).
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, None, 0, &OwedPasses::new());
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_44,
                    serial: 41_440,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            assert!(
                zone.requeue_preempted(slot, member, &OwedPasses::new())
                    .is_queued()
            );

            let (kernel, root) = bootstrap(14_144);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 44);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            let publisher =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            let running = crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    scheduler.make_runnable(root.thread().key()).unwrap();
                    let running = scheduler.take(&executor).unwrap();
                    assert!(
                        !scheduler.has_deadline(executor.id()),
                        "before publish_stopped_zone_slot binds CPU 0, slot 0 is unbound"
                    );
                    let loaded = publish_stopped_zone_slot(
                        StoppedSlotLoad {
                            slot,
                            driver: ZoneSlotDriver::new(std::num::NonZeroU64::new(1).unwrap()),
                            mm: crate::kernel::MmId::from_raw_u64(MM).unwrap(),
                            serial: root.thread().key().serial,
                            bound_cpu: Some(GuestCpuId::new(0)),
                            affinity: carrick_sched_core::AffinitySource::UNBOUND,
                            residency: None,
                        },
                        &mut NoopStoppedBackend,
                    )
                    .unwrap();
                    assert_eq!(
                        loaded,
                        crate::dispatch::carrier_loop::StoppedSlotLoaded::Runs
                    );
                    running
                })
            });
            assert_eq!(zone.slot(slot).bound_cpu(), Some(0));
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "reset_slot keeps the queued member on slot 0"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "loading a host thread onto a slot with zone-queued work must arm fairness demand"
            );
            drop(running);
            scheduler.close();
        }

        /// #4141, the affinity-unhold edge: a native member held because its
        /// affinity excluded CPU 0 becomes eligible after `sched_setaffinity`,
        /// and `el1_zone::probe_held_completions` places it directly onto live
        /// slot 0 without passing through `deliver_placement`. That placement
        /// must raise a demand recompute for CPU 0's host-loaded residency.
        #[test]
        fn an_affinity_unhold_onto_a_live_slot_is_fairness_demand_on_its_cpu() {
            use carrick_sched_core::OwedPasses;
            const MM: u64 = 0x4141_4000;
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            zone.enter_guest(slot);

            // Park a native member whose affinity excludes CPU 0, expire its
            // timer onto the host handback route, and place it: it lands Held.
            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 41_45,
                    serial: 41_450,
                    mm: MM,
                    file_table: 9,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1 << 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));
            let seq = zone.next_seq(member);
            {
                let guard = zone
                    .lock(
                        carrick_sched_core::ZoneTables::bucket_of(MM, 0x4800),
                        &crate::el1_zone::HostLockWait,
                    )
                    .unwrap();
                zone.arm_timer_result(slot, member, seq, carrick_guest_arch::NativeReturnWord(0))
                    .unwrap();
                zone.enqueue(&guard, member, seq, MM, 0x4800, u32::MAX, 0)
                    .unwrap();
            }
            zone.set_deadline(member, 100);
            zone.publish_park(member, seq);
            zone.leave_guest(slot, &crate::el1_zone::HostLockWait, &OwedPasses::new());
            assert!(zone.take_foreign_timer(slot).unwrap().native);
            assert!(zone.reset_slot(slot));
            zone.drive(slot, 1, &OwedPasses::new());
            zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
            zone.enter_guest(slot);
            crate::el1_zone::with_test_zone(zone, || {
                crate::el1_zone::expire_native_timers(
                    zone,
                    carrick_sched_core::CounterTick::new(100),
                );
            });
            assert_eq!(
                zone.slot(slot).queued(),
                0,
                "excluded affinity keeps the member held off slot 0"
            );

            let (kernel, root) = bootstrap(14_145);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 45);
            let scheduler = Arc::new(Scheduler::new_with_policy(
                Arc::clone(&kernel),
                Arc::new(PinToCpuZero(1)),
            ));
            let executor = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            assert!(!scheduler.has_deadline(executor.id()), "uncontended");

            // Now allow CPU 0 and pay affinity probe debt via the production entry.
            zone.record(member).set_affinity(1 << 0);
            let publisher =
                crate::el1_zone::carrier_handback_publisher(Arc::downgrade(&scheduler), None, None);
            crate::el1_zone::with_test_handback_publisher(publisher, || {
                crate::el1_zone::with_test_zone(zone, || {
                    crate::el1_zone::probe_held_completions();
                });
            });
            assert_eq!(
                zone.slot(slot).queued(),
                1,
                "probe_held_completions placed the member onto live slot 0"
            );
            assert_eq!(
                scheduler.scheduler_summary().host_queued,
                0,
                "no host-queued row stands for it"
            );
            assert!(
                scheduler.has_deadline(executor.id()),
                "unholding a ring member onto CPU 0's live slot must arm fairness demand"
            );
            drop(running);
            scheduler.close();
        }

        /// #4141: once a ring member sits on CPU 0's zone queue with zero host
        /// rows, every scheduler fairness query (`need_resched`,
        /// `note_syscall_boundary`, `should_preempt`, `fail_runnable_exact`)
        /// must count `ZoneTables::queued_on_cpu(cpu)` on CPU 0 — and must not
        /// spuriously keep or trigger fairness on CPU 1, whose zone queue is
        /// empty.
        #[test]
        fn a_zone_queued_thread_keeps_fairness_and_preempts_at_syscall_boundary_on_its_cpu() {
            use crate::kernel::scheduler::preemption::{
                ManualClock, MonotonicClock, PreemptionReasons,
            };
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot0 = carrick_el1_abi::SlotId::new(0);
            let slot1 = carrick_el1_abi::SlotId::new(1);
            let passes = carrick_sched_core::OwedPasses::new();
            zone.drive(slot0, 1, &passes);
            zone.publish_slot(slot0, 0, Some(0), 0, &passes);
            zone.drive(slot1, 2, &passes);
            zone.publish_slot(slot1, 0, Some(1), 0, &passes);

            let member = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: 14_149,
                    serial: 14_149,
                    mm: 7,
                    file_table: 0,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1 << 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.requeue_preempted(slot0, member, &passes).is_queued());
            assert_eq!(zone.queued_on_cpu(0), 1);
            assert_eq!(zone.queued_on_cpu(1), 0);

            let (kernel, root) = bootstrap(14_146);
            root.thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            let peer_cpu1 = sibling(&kernel, &root, 14_147);
            peer_cpu1
                .thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
            let doomed = sibling(&kernel, &root, 14_148);
            doomed
                .thread()
                .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
            publish(&root, 46);
            publish(&peer_cpu1, 47);
            publish(&doomed, 48);

            let clock = Arc::new(ManualClock::new(std::time::Instant::now()));
            let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
                Arc::clone(&kernel),
                Arc::new(GuestCpuPolicy::new(2)),
                Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            ));
            let exec0 = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            let exec1 = scheduler
                .register_executor_bound(
                    Arc::new(RecordingKick::default()),
                    Some(GuestCpuId::new(1)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            scheduler.make_runnable(peer_cpu1.thread().key()).unwrap();
            let running0 = scheduler.take(&exec0).unwrap();
            let running1 = scheduler.take(&exec1).unwrap();
            assert_eq!(scheduler.queued_len(), 0);

            crate::el1_zone::with_test_zone(zone, || {
                // 1. `need_resched` reflects live zone demand on CPU 0.
                assert!(
                    scheduler.need_resched(),
                    "need_resched must see zone-queued demand on CPU 0's residency"
                );

                // 2. Recompute arms a fairness deadline for CPU 0, not CPU 1;
                // advancing past the quantum sets FAIRNESS on CPU 0 only.
                scheduler.recompute_demand();
                assert!(scheduler.has_deadline(exec0.id()));
                assert!(!scheduler.has_deadline(exec1.id()));
                let quantum = scheduler
                    .binding_residency(exec0.id())
                    .unwrap()
                    .budget
                    .quantum();
                clock.advance(quantum);
                let due = scheduler.poll_due_preemption_requests();
                assert_eq!(due.len(), 1);
                assert_eq!(due[0].binding.executor(), exec0.id());

                // 3. `note_syscall_boundary` keeps FAIRNESS on CPU 0 and clears
                // it on CPU 1 (which has no host or zone queue demand).
                assert!(scheduler.set_preemption_reason(exec1.id(), PreemptionReasons::FAIRNESS));
                scheduler.note_syscall_boundary(&running0);
                scheduler.note_syscall_boundary(&running1);
                assert!(
                    scheduler
                        .binding_residency(exec0.id())
                        .unwrap()
                        .reasons
                        .contains(PreemptionReasons::FAIRNESS),
                    "syscall boundary must not drop FAIRNESS while CPU 0's zone queue is non-empty"
                );
                assert!(
                    !scheduler
                        .binding_residency(exec1.id())
                        .unwrap()
                        .reasons
                        .contains(PreemptionReasons::FAIRNESS),
                    "syscall boundary must still clear FAIRNESS on uncontended CPU 1"
                );

                // 4. `should_preempt` answers true on CPU 0 (both via FAIRNESS
                // and via elapsed quantum alone) and false on uncontended CPU 1.
                assert!(
                    scheduler.should_preempt(&running0),
                    "should_preempt must honour FAIRNESS for zone demand on CPU 0"
                );
                assert!(scheduler.set_preemption_reason(exec1.id(), PreemptionReasons::FAIRNESS));
                assert!(
                    !scheduler.should_preempt(&running1),
                    "should_preempt must not preempt CPU 1 with zero demand on CPU 1"
                );
                assert!(scheduler.clear_preemption_reason(exec0.id(), PreemptionReasons::FAIRNESS));
                assert!(
                    scheduler.should_preempt(&running0),
                    "should_preempt must honour elapsed quantum for zone demand on CPU 0"
                );

                // 5. `fail_runnable_exact` draining the host queue to 0 keeps
                // FAIRNESS on CPU 0 (zone-queued) and clears it on CPU 1 (empty).
                scheduler.make_runnable(doomed.thread().key()).unwrap();
                let doomed_gen = doomed.thread().execution_state().generation().unwrap();
                assert!(scheduler.set_preemption_reason(exec0.id(), PreemptionReasons::FAIRNESS));
                assert!(scheduler.set_preemption_reason(exec1.id(), PreemptionReasons::FAIRNESS));
                scheduler
                    .fail_runnable_exact(
                        doomed.thread().key(),
                        doomed_gen,
                        crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
                    )
                    .unwrap();
                assert_eq!(scheduler.queued_len(), 0);
                assert!(
                    scheduler
                        .binding_residency(exec0.id())
                        .unwrap()
                        .reasons
                        .contains(PreemptionReasons::FAIRNESS),
                    "draining host queue must not clear FAIRNESS on CPU 0 while zone work waits"
                );
                assert!(
                    !scheduler
                        .binding_residency(exec1.id())
                        .unwrap()
                        .reasons
                        .contains(PreemptionReasons::FAIRNESS),
                    "draining host queue must clear FAIRNESS on uncontended CPU 1"
                );
            });

            drop(running0);
            drop(running1);
            scheduler.close();
        }

        /// #4026 review P0-1, the zone control claim: a control wake inside
        /// the seat handoff window claims the parked record for the host and
        /// latches Ready, but the thread is not claimable until its
        /// registration is enrolled. Then it is published once, holding
        /// that event.
        #[test]
        fn zone_control_claim_during_handoff_waits_for_enrolment() {
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let (kernel, root) = bootstrap(12_469);
            publish(&root, 34);
            let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
            let service = CarrierWaitService::new(Arc::clone(&scheduler));
            let executor = scheduler
                .register_executor(Arc::new(RecordingKick::default()))
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            let identity = carrick_el1_abi::ThreadIdentity {
                tid: root.thread().key().tid.raw() as u64,
                serial: root.thread().key().serial.raw(),
                mm: root.shared().mm().id().raw(),
                file_table: 0,
                generation: running.generation().raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let record_id = zone.alloc_record(identity).unwrap();
            let seq = zone.next_seq(record_id);
            zone.publish_park(record_id, seq);
            let record = zone.record_ref(record_id);
            let current = root
                .task_binding()
                .capture(root.thread().key().tid)
                .unwrap();
            let continuation = BlockedContinuation::from_zone_park(
                ContinuationCapture::from_lease(
                    &current,
                    running.lease(),
                    SyscallRequest::new(98, SyscallArgs([0; 6])),
                    RestartClass::Never,
                )
                .unwrap(),
                crate::kernel::continuation::ZoneWait::new(
                    zone.mint_host_zone_park(record).unwrap(),
                    seq,
                ),
                None,
            );
            let continuation_id = continuation.id();
            // Prepared, not enrolled: the settlement enrols it after it
            // releases the seat.
            let registration = service.prepare_registration(&continuation);
            scheduler.begin_switch_out(&running).unwrap();
            let at_clear = Arc::new(Barrier::new(2));
            let release = Arc::new(Barrier::new(2));
            scheduler.install_continuation_settlement_barriers(
                Arc::clone(&at_clear),
                Arc::clone(&release),
            );
            let settler = Arc::clone(&scheduler);
            let settle = thread::spawn(move || {
                settler.settle_blocked_continuation(running, continuation, registration)
            });
            at_clear.wait();
            let blocked = root.thread().execution_state();
            assert!(matches!(blocked, ThreadExecutionState::Blocked { .. }));

            scheduler.wake_control(root.thread().key()).unwrap();
            assert!(
                matches!(
                    zone.live(record).unwrap().claim(),
                    carrick_el1_abi::Claim::Host { .. }
                ),
                "the control owner claimed the record for the host"
            );
            assert_eq!(
                root.thread().execution_state(),
                blocked,
                "an unenrolled zone continuation is not made runnable"
            );
            assert_eq!(scheduler.queued_len(), 0);
            assert!(scheduler.try_take(&executor).unwrap().is_none());

            release.wait();
            settle.join().unwrap().unwrap();
            assert_eq!(scheduler.queued_len(), 1, "published once, after enrolment");
            let running = scheduler.take(&executor).unwrap();
            let owned = running.lease().blocked_continuation().unwrap();
            assert_eq!(owned.id(), continuation_id);
            assert_eq!(
                owned.ready_event(),
                Ok(crate::kernel::continuation::ContinuationEvent::Ready),
                "the latched control claim is the enrolled registration's event"
            );
            assert_eq!(scheduler.queued_len(), 0, "one row, not two");
            scheduler
                .settle_failed(
                    running,
                    crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
                )
                .unwrap();
        }

        #[test]
        fn failed_zone_load_settlement_retires_only_its_owned_continuation() {
            let _region = ZoneRegion::new();
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let (kernel, root) = bootstrap(12_468);
            publish(&root, 33);
            let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
            let service = CarrierWaitService::new(Arc::clone(&scheduler));
            let executor = scheduler
                .register_executor(Arc::new(RecordingKick::default()))
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&executor).unwrap();
            let identity = carrick_el1_abi::ThreadIdentity {
                tid: root.thread().key().tid.raw() as u64,
                serial: root.thread().key().serial.raw(),
                mm: root.shared().mm().id().raw(),
                file_table: 0,
                generation: running.generation().raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let record_id = zone.alloc_record(identity).unwrap();
            let seq = zone.next_seq(record_id);
            zone.publish_park(record_id, seq);
            let record = zone.record_ref(record_id);
            let current = root
                .task_binding()
                .capture(root.thread().key().tid)
                .unwrap();
            let continuation = BlockedContinuation::from_zone_park(
                ContinuationCapture::from_lease(
                    &current,
                    running.lease(),
                    SyscallRequest::new(98, SyscallArgs([0; 6])),
                    RestartClass::Never,
                )
                .unwrap(),
                crate::kernel::continuation::ZoneWait::new(
                    zone.mint_host_zone_park(record).unwrap(),
                    seq,
                ),
                None,
            );
            let continuation_id = continuation.id();
            let mut registration = service.prepare_registration(&continuation);
            service.enroll(&mut registration).unwrap();
            scheduler
                .settle_blocked_continuation(running, continuation, registration)
                .unwrap();
            assert!(matches!(
                zone.live(record).unwrap().claim(),
                carrick_el1_abi::Claim::Parked { .. }
            ));

            // A notification is not ownership of the parked EL1 context.
            // Exercise both scheduler entry points before the control owner
            // claims the record; neither may admit a host restore.
            let blocked = root.thread().execution_state();
            let target = ExactWakeTarget::new(
                root.task().key(),
                root.thread().key(),
                blocked.generation().unwrap(),
            )
            .for_continuation(continuation_id);
            for exact in [false, true] {
                if exact {
                    scheduler.wake_exact(target).unwrap();
                } else {
                    scheduler.wake(root.thread().key()).unwrap();
                }
                assert_eq!(root.thread().execution_state(), blocked);
                assert_eq!(scheduler.queued_len(), 0);
                assert!(matches!(
                    zone.live(record).unwrap().claim(),
                    carrick_el1_abi::Claim::Parked { seq: parked } if parked == seq
                ));
            }

            scheduler.wake_control(root.thread().key()).unwrap();
            assert!(matches!(
                zone.live(record).unwrap().claim(),
                carrick_el1_abi::Claim::Host { .. }
            ));
            assert_eq!(
                scheduler.queued_len(),
                1,
                "the zone claim must queue its enrolled owner"
            );
            let running = scheduler.take(&executor).unwrap();
            let owned = running.lease().blocked_continuation().unwrap();
            assert_eq!(owned.id(), continuation_id);
            assert_eq!(owned.zone_wait().unwrap().record, record);
            assert_eq!(
                owned.ready_event(),
                Ok(crate::kernel::continuation::ContinuationEvent::Ready),
                "the control claim must publish Ready on the exact zone registration"
            );

            // This is the scheduler settlement used after a backend refuses load.
            scheduler
                .settle_failed(
                    running,
                    crate::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
                )
                .unwrap();
            assert!(
                zone.live(record).is_none(),
                "failed load retained its zone allocation"
            );
            assert_eq!(
                zone.record(record_id).incarnation(),
                record.incarnation + 1,
                "failed-load settlement must retire the record exactly once"
            );
            assert!(matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Failed { .. }
            ));
            assert_eq!(scheduler.queued_len(), 0);
            let replacement = zone.alloc_host_runnable(identity).unwrap();
            assert_eq!(replacement, record_id);
            let replacement_ref = zone.record_ref(replacement);
            assert_ne!(replacement_ref, record);
            assert!(zone.live(replacement_ref).is_some());
            scheduler.publish_zone_handback(record);
            assert!(
                zone.live(replacement_ref).is_some(),
                "late handback retired replacement"
            );
            assert_eq!(scheduler.queued_len(), 0);
            zone.free_record(replacement);
        }

        /// A thread that is merely ABSENT from the exact scheduler registry is not
        /// a reaped thread: the kernel graph has no zombie and no retirement for
        /// it, so nothing proves that generation will never run again. Round 4
        /// called that shape a reap, retired a reachable authority and published
        /// nothing — RED here as `retired = [(thread, generation)]` and no abort
        /// request. It is now a lost exact transition, which ends the carrier
        /// through lane B's sink with a post-mortem that names the thread, both
        /// generations and both kernel views.
        #[test]
        fn an_absent_but_non_terminal_target_is_a_lost_transition_not_a_reap() {
            let (kernel, root) = bootstrap(12_413);
            publish(&root, 83);
            let scheduler = Scheduler::new(Arc::clone(&kernel));
            let key = root.thread().key();
            let generation = root
                .thread()
                .execution_state()
                .generation()
                .expect("published root generation");
            let executor = scheduler
                .register_executor(Arc::new(RecordingKick::default()) as Arc<dyn ExecutorKick>)
                .unwrap();
            let authority = scheduler.admit_root(key, generation).unwrap();
            scheduler.make_runnable(key).unwrap();
            authority
                .publish(&scheduler, Arc::clone(root.thread()))
                .expect("activation publishes the admitted row");
            let running = scheduler.take(&executor).unwrap();
            let claimed_generation = running.generation();

            let observer = Arc::new(RecordDroppingObserver {
                kernel: Arc::clone(&kernel),
                task: root.thread().task_key().id,
                on_kind: super::SchedulerGenerationTransition::Runnable,
                held: parking_lot::Mutex::new(BTreeMap::from([(
                    (key, claimed_generation),
                    authority,
                )])),
                retired: parking_lot::Mutex::new(Vec::new()),
            });
            scheduler
                .install_generation_observer(
                    Arc::clone(&observer) as Arc<dyn super::SchedulerGenerationObserver>
                )
                .unwrap();

            // The settlement still FINISHES: an abandoned transaction leaves the
            // executor bound with the claim unfinished, which is a second failure
            // on top of the first.
            let disposition = scheduler
                .settle_runnable_successor(running)
                .expect("the settlement itself always finishes");
            assert_eq!(
                disposition,
                super::SettlementDisposition::LostExactTransition
            );

            assert!(
                observer.retired.lock().is_empty(),
                "a reachable generation's authority is not the scheduler's to retire"
            );
            let reason = crate::kernel::debug::take_abort_request()
                .expect("a lost exact transition ends the carrier through the post-mortem sink");
            match reason {
                crate::kernel::debug::AbortReason::LostExactTransition {
                    tid,
                    serial,
                    predecessor,
                    successor,
                    ..
                } => {
                    assert_eq!(tid, key.tid.raw());
                    assert_eq!(serial, key.serial.raw());
                    assert_eq!(predecessor, claimed_generation.raw());
                    assert_eq!(successor, claimed_generation.raw() + 1);
                }
                other => panic!("wrong abort reason: {other:?}"),
            }
        }
    }

    #[test]
    fn settle_exec_consumed_exited_settles_terminal_and_cleans_up() {
        let (kernel, context) = bootstrap(11_090);
        publish(&context, 90);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let lease = running.take_lease();
        let consumed = context.thread().exit_predecessor_for_exec(lease).unwrap();
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Exited { .. }
        ));
        scheduler
            .settle_exec_consumed_exited(running, consumed)
            .expect("settle exec consumed exited");
        scheduler.unregister_executor(&registration).unwrap();
    }

    #[test]
    fn settle_exec_consumed_exited_rejects_mismatched_authority() {
        let (kernel, context) = bootstrap(11_091);
        publish(&context, 91);
        let scheduler = Scheduler::new(Arc::clone(&kernel));
        let kick = Arc::new(RecordingKick::default());
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        scheduler.make_runnable(context.thread().key()).unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let lease = running.take_lease();
        let consumed = context.thread().exit_predecessor_for_exec(lease).unwrap();

        let (other_kernel, other_context) = bootstrap(11_092);
        publish(&other_context, 92);
        let other_scheduler = Scheduler::new(other_kernel);
        let other_reg = other_scheduler
            .register_executor(Arc::new(RecordingKick::default()))
            .unwrap();
        other_scheduler
            .make_runnable(other_context.thread().key())
            .unwrap();
        let mut other_running = other_scheduler.take(&other_reg).unwrap();
        let other_lease = other_running.take_lease();
        let other_consumed = other_context
            .thread()
            .exit_predecessor_for_exec(other_lease)
            .unwrap();

        let err = scheduler.settle_exec_consumed_exited(running, other_consumed);
        assert!(matches!(
            err,
            Err(super::SchedulerError::Queue(
                super::RunQueueError::AuthorityMismatch
            ))
        ));

        other_scheduler
            .settle_exec_consumed_exited(other_running, consumed)
            .unwrap_err();
    }
}
