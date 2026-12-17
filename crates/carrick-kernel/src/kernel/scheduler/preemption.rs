//! Per-binding residency state, deadline tracking, and preemption coordination.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use carrick_hal::{GuestCpuId, RunBudget};

use crate::kernel::objects::{ExecutionGeneration, ExecutorId, ThreadKey};
use crate::kernel::scheduler::ExecutorBinding;

bitflags::bitflags! {
    /// Independent, typed preemption reasons.
    ///
    /// Maintaining reasons independently guarantees that cancelling fairness
    /// does not clear a concurrent signal or control preemption request.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct PreemptionReasons: u32 {
        /// Quantum budget expired under contention.
        const FAIRNESS         = 1 << 0;
        /// Pending signal delivery to this thread.
        const SIGNAL           = 1 << 1;
        /// Carrier/VM administrative pause or breakpoint.
        const CONTROL          = 1 << 2;
        /// Whole-carrier quiesce for fork or snapshot.
        const QUIESCE          = 1 << 3;
        /// Return from host-wait operation.
        const HOST_WAIT_RETURN = 1 << 4;
    }
}

/// The order of one scheduler's demand observations: a recompute that takes
/// a later sequence read its demand after every earlier one began, so its
/// verdicts supersede theirs (#4142 review P0-4).
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct DemandObservationSeq(u64);

impl DemandObservationSeq {
    pub const NONE: Self = Self(0);

    /// The next observation. A `u64` count of recomputes never wraps in a
    /// run; saturating keeps the order total if it ever did.
    #[must_use]
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Monotonically increasing ticket identifying a residency demand phase.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DemandTicket(pub u64);

impl fmt::Display for DemandTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ticket#{}", self.0)
    }
}

/// Monotonic clock source for scheduling deadlines and residency measurement.
pub trait MonotonicClock: Send + Sync + fmt::Debug {
    fn now(&self) -> Instant;
}

/// Production monotonic clock using the host monotonic time.
#[derive(Debug, Default)]
pub struct HostMonotonicClock;

impl MonotonicClock for HostMonotonicClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Controllable monotonic clock for deterministic, VM-free scheduling tests.
#[derive(Debug)]
pub struct ManualClock {
    now: parking_lot::Mutex<Instant>,
    notify: parking_lot::Mutex<Vec<Arc<parking_lot::Condvar>>>,
}

impl ManualClock {
    pub fn new(start: Instant) -> Self {
        Self {
            now: parking_lot::Mutex::new(start),
            notify: parking_lot::Mutex::new(Vec::new()),
        }
    }

    pub fn with_condvar(start: Instant, notify: Arc<parking_lot::Condvar>) -> Self {
        Self {
            now: parking_lot::Mutex::new(start),
            notify: parking_lot::Mutex::new(vec![notify]),
        }
    }

    pub fn attach_condvar(&self, notify: Arc<parking_lot::Condvar>) {
        self.notify.lock().push(notify);
    }

    pub fn advance(&self, duration: Duration) {
        let mut now = self.now.lock();
        *now += duration;
        let condvars = self.notify.lock().clone();
        for cv in condvars {
            cv.notify_all();
        }
    }
}

impl MonotonicClock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock()
    }
}

impl<T: ?Sized + MonotonicClock> MonotonicClock for Arc<T> {
    fn now(&self) -> Instant {
        (**self).now()
    }
}

/// Execution budget one binding has already spent in its quantum.
///
/// A fresh claim starts at [`ConsumedRunTime::NONE`]. An inline host wait
/// carries the binding's spent run time across the wait (the wait itself is
/// not charged), so a thread whose every syscall steps away to the host still
/// exhausts its quantum while a sibling waits for the CPU.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct ConsumedRunTime(Duration);

impl ConsumedRunTime {
    /// A new dispatch: nothing of the quantum is spent.
    pub const NONE: Self = Self(Duration::ZERO);

    pub const fn as_duration(self) -> Duration {
        self.0
    }
}

/// Maximum number of signal-transition fairness slice refreshes per residency
/// (1 for caught-signal frame delivery + 1 for `rt_sigreturn`). Bounding the
/// refreshes guarantees forward progress after EL1 signal transitions slower
/// than a host quantum without letting a guest starve siblings by spamming
/// `rt_sigreturn` (#4142).
pub const MAX_SIGNAL_SLICE_REFRESHES: u8 = 2;

/// Active residency of a thread executing on a bound executor.
#[derive(Clone, Debug)]
pub struct BindingResidency {
    pub binding: ExecutorBinding,
    pub ticket: DemandTicket,
    pub start: Instant,
    pub budget: RunBudget,
    pub reasons: PreemptionReasons,
    pub cpu: GuestCpuId,
    pub thread: ThreadKey,
    pub generation: ExecutionGeneration,
    pub ticket_claimed: bool,
    pub signal_slice_refreshes: u8,
}

/// Immutable snapshot of an executor's residency for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingResidencySnapshot {
    pub binding: ExecutorBinding,
    pub ticket: DemandTicket,
    pub budget: RunBudget,
    pub reasons: PreemptionReasons,
    pub cpu: GuestCpuId,
    pub thread: ThreadKey,
    pub generation: ExecutionGeneration,
}

/// A preemption request due for delivery to a running executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreemptionRequest {
    pub binding: ExecutorBinding,
    pub ticket: DemandTicket,
    pub reasons: PreemptionReasons,
    pub cpu: GuestCpuId,
}

/// An entry in the ordered deadline set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadlineEntry {
    pub binding: ExecutorBinding,
    pub ticket: DemandTicket,
    pub deadline: Instant,
    pub reasons: PreemptionReasons,
    pub cpu: GuestCpuId,
}

/// Outcome from waiting on preemption work.
#[derive(Debug)]
pub enum PreemptionWork {
    Due(Vec<PreemptionRequest>),
    Shutdown,
}

/// Outcome of attempting to deliver a preemption request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryOutcome {
    Delivered,
    Stale,
    Cancelled,
    Coalesced,
}

/// Typed error when attaching or spawning a preemption driver.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PreemptionDriverError {
    #[error("a preemption driver is already attached to this scheduler")]
    AlreadyAttached,
    #[error("failed to spawn preemption driver thread: {0}")]
    SpawnFailed(String),
    /// Only a scheduler whose preemption driver is attached and not stopped
    /// may own host fairness (`HostFairnessOwner`).
    #[error("no running preemption driver is attached to this scheduler")]
    NotAttached,
    #[error("the scheduler is closed to preemption driver work")]
    SchedulerClosed,
    #[error("another preemption driver owns this zone's host fairness")]
    FairnessZoneClaimed,
}

/// Internal preemption state owned by the [`crate::kernel::Scheduler`].
pub struct PreemptionState {
    pub(crate) residencies: BTreeMap<ExecutorId, BindingResidency>,
    pub(crate) deadlines: BTreeMap<(Instant, ExecutorId), DeadlineEntry>,
    pub(crate) executor_deadlines: BTreeMap<ExecutorId, Instant>,
    pub(crate) demand_counter: u64,
    /// The last demand observation taken ([`DemandObservationSeq`]): each
    /// recompute takes the next one under this lock before it reads any
    /// demand, so a later sequence saw every change an earlier one saw.
    pub(crate) demand_observed: DemandObservationSeq,
    /// The newest demand observation whose verdicts were applied. An older
    /// observation is stale and applies nothing (#4142 review P0-4).
    pub(crate) demand_applied: DemandObservationSeq,
    pub(crate) event_sequence: Arc<AtomicU64>,
    pub(crate) clock: Arc<dyn MonotonicClock>,
    shutdown: bool,
    driver_attached: bool,
    /// The running driver's host-fairness claim, taken by its own thread
    /// (`RunningDriver`) and retired by
    /// [`Self::stop_driver`], which every detach follows.
    pub(super) host_fairness: Option<super::HostFairnessOwner>,
}

impl fmt::Debug for PreemptionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreemptionState")
            .field("residencies", &self.residencies.len())
            .field("deadlines", &self.deadlines.len())
            .field("demand_counter", &self.demand_counter)
            .field(
                "event_sequence",
                &self.event_sequence.load(Ordering::Relaxed),
            )
            .field("clock", &self.clock)
            .field("shutdown", &self.shutdown)
            .field("driver_attached", &self.driver_attached)
            .field("host_fairness", &self.host_fairness.is_some())
            .finish()
    }
}

impl PreemptionState {
    pub fn new(clock: Arc<dyn MonotonicClock>, event_sequence: Arc<AtomicU64>) -> Self {
        Self {
            residencies: BTreeMap::new(),
            deadlines: BTreeMap::new(),
            executor_deadlines: BTreeMap::new(),
            demand_counter: 0,
            demand_observed: DemandObservationSeq::NONE,
            demand_applied: DemandObservationSeq::NONE,
            event_sequence,
            clock,
            shutdown: false,
            driver_attached: false,
            host_fairness: None,
        }
    }

    pub fn next_sequence(&self) -> u64 {
        self.event_sequence.fetch_add(1, Ordering::Relaxed)
    }

    fn next_ticket(&mut self) -> DemandTicket {
        self.demand_counter = self.demand_counter.saturating_add(1);
        DemandTicket(self.demand_counter)
    }

    /// Register the residency of `binding`. `consumed` is execution budget
    /// the same binding already spent before an inline host wait; the new
    /// residency starts that far into its quantum, so stepping away to the
    /// host never refunds run time a waiting sibling is owed.
    pub fn register_residency(
        &mut self,
        binding: ExecutorBinding,
        cpu: GuestCpuId,
        budget: RunBudget,
        thread: ThreadKey,
        generation: ExecutionGeneration,
        consumed: ConsumedRunTime,
    ) -> (DemandTicket, u64) {
        let ticket = self.next_ticket();
        let sequence = self.next_sequence();
        let now = self.clock.now();
        let start = now.checked_sub(consumed.0).unwrap_or(now);
        let residency = BindingResidency {
            binding,
            ticket,
            start,
            budget,
            reasons: PreemptionReasons::empty(),
            cpu,
            thread,
            generation,
            ticket_claimed: false,
            signal_slice_refreshes: 0,
        };
        self.residencies.insert(binding.executor(), residency);
        (ticket, sequence)
    }

    pub fn finalize_residency(&mut self, executor: ExecutorId) -> Option<BindingResidency> {
        self.cancel_deadline(executor);
        self.residencies.remove(&executor)
    }

    /// Run time `residency` has consumed by now: what a host wait that ends
    /// it must carry into the binding's resumed residency.
    pub fn consumed_by(&self, residency: &BindingResidency) -> ConsumedRunTime {
        ConsumedRunTime(self.clock.now().saturating_duration_since(residency.start))
    }

    pub fn binding_residency(&self, executor: ExecutorId) -> Option<BindingResidencySnapshot> {
        self.residencies
            .get(&executor)
            .map(|r| BindingResidencySnapshot {
                binding: r.binding,
                ticket: r.ticket,
                budget: r.budget,
                reasons: r.reasons,
                cpu: r.cpu,
                thread: r.thread,
                generation: r.generation,
            })
    }

    pub fn add_preemption_reason(
        &mut self,
        executor: ExecutorId,
        reasons: PreemptionReasons,
    ) -> bool {
        if let Some(residency) = self.residencies.get_mut(&executor) {
            if !residency.reasons.contains(reasons) {
                residency.reasons.insert(reasons);
                residency.ticket_claimed = false;
            }
            true
        } else {
            false
        }
    }

    pub fn clear_preemption_reason(
        &mut self,
        executor: ExecutorId,
        reasons: PreemptionReasons,
    ) -> bool {
        if let Some(residency) = self.residencies.get_mut(&executor) {
            residency.reasons.remove(reasons);
            true
        } else {
            false
        }
    }

    /// Re-anchor a residency's fairness slice when EL1 just completed caught
    /// signal delivery or `rt_sigreturn` and a pure-`FAIRNESS` host kick
    /// bounced the return boundary before EL0 retired an instruction (#4142).
    ///
    /// Refuses mismatched bindings, any non-`FAIRNESS` preemption reason
    /// (`SIGNAL`, `CONTROL`, `QUIESCE`, `HOST_WAIT_RETURN`), or residencies
    /// that already exhausted [`MAX_SIGNAL_SLICE_REFRESHES`], leaving state
    /// untouched on refusal. Advances `ticket` so any in-flight request from
    /// the expired slice is rejected as stale.
    pub fn refresh_fairness_slice_for_signal(&mut self, binding: &ExecutorBinding) -> bool {
        let executor = binding.executor();
        let now = self.clock.now();
        let eligible = self.residencies.get(&executor).is_some_and(|r| {
            let fairness_due = r.reasons.contains(PreemptionReasons::FAIRNESS)
                || now.saturating_duration_since(r.start) >= r.budget.quantum();
            r.binding == *binding
                && r.reasons.difference(PreemptionReasons::FAIRNESS).is_empty()
                && fairness_due
                && r.signal_slice_refreshes < MAX_SIGNAL_SLICE_REFRESHES
        });
        if !eligible {
            return false;
        }
        let next_ticket = self.next_ticket();
        let deadline = {
            let Some(residency) = self.residencies.get_mut(&executor) else {
                return false;
            };
            residency.signal_slice_refreshes = residency.signal_slice_refreshes.saturating_add(1);
            residency.ticket = next_ticket;
            residency.start = now;
            residency.reasons.remove(PreemptionReasons::FAIRNESS);
            residency.ticket_claimed = false;
            now + residency.budget.quantum()
        };
        self.schedule_deadline(executor, deadline, PreemptionReasons::FAIRNESS);
        true
    }

    pub fn should_preempt(&self, binding: &ExecutorBinding, queue_len: usize) -> bool {
        if let Some(residency) = self.residencies.get(&binding.executor()) {
            if residency.binding != *binding {
                return false;
            }
            if !residency
                .reasons
                .difference(PreemptionReasons::FAIRNESS)
                .is_empty()
            {
                return true;
            }
            if residency.reasons.contains(PreemptionReasons::FAIRNESS) && queue_len > 0 {
                return true;
            }
            if queue_len > 0 {
                let now = self.clock.now();
                let elapsed = now.saturating_duration_since(residency.start);
                if elapsed >= residency.budget.quantum() {
                    return true;
                }
            }
        }
        false
    }

    pub fn has_pending_preemptions(&self) -> bool {
        self.residencies.values().any(|r| !r.reasons.is_empty())
    }

    pub fn has_expired_budgets(&self) -> bool {
        let now = self.clock.now();
        self.residencies
            .values()
            .any(|r| now.saturating_duration_since(r.start) >= r.budget.quantum())
    }

    /// Stop the driver. Its fairness claim retires here, atomically with
    /// the stop: a stopped driver never holds host fairness.
    pub(super) fn stop_driver(&mut self) {
        self.shutdown = true;
        drop(self.host_fairness.take());
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown
    }

    pub(super) fn attach_driver(&mut self) -> Result<(), PreemptionDriverError> {
        if self.driver_attached {
            return Err(PreemptionDriverError::AlreadyAttached);
        }
        self.driver_attached = true;
        Ok(())
    }

    pub(super) fn detach_driver(&mut self) {
        self.driver_attached = false;
        self.shutdown = false;
    }

    pub fn is_driver_attached(&self) -> bool {
        self.driver_attached
    }

    pub fn schedule_deadline(
        &mut self,
        executor: ExecutorId,
        deadline: Instant,
        reasons: PreemptionReasons,
    ) {
        if let Some(residency) = self.residencies.get(&executor) {
            if let Some(old_deadline) = self.executor_deadlines.remove(&executor) {
                self.deadlines.remove(&(old_deadline, executor));
            }
            let entry = DeadlineEntry {
                binding: residency.binding,
                ticket: residency.ticket,
                deadline,
                reasons,
                cpu: residency.cpu,
            };
            self.executor_deadlines.insert(executor, deadline);
            self.deadlines.insert((deadline, executor), entry);
        }
    }

    pub fn cancel_deadline(&mut self, executor: ExecutorId) -> bool {
        if let Some(old_deadline) = self.executor_deadlines.remove(&executor) {
            self.deadlines.remove(&(old_deadline, executor)).is_some()
        } else {
            false
        }
    }

    pub fn has_deadline(&self, executor: ExecutorId) -> bool {
        self.executor_deadlines.contains_key(&executor)
    }

    pub fn deadline_for(&self, executor: ExecutorId) -> Option<Instant> {
        self.executor_deadlines.get(&executor).copied()
    }

    pub fn earliest_deadline(&self) -> Option<Instant> {
        self.deadlines.first_key_value().map(|((inst, _), _)| *inst)
    }

    pub fn live_deadline_count(&self) -> usize {
        self.deadlines.len()
    }

    pub fn poll_due_requests(&mut self) -> Vec<PreemptionRequest> {
        let now = self.clock.now();
        let mut due_executors = Vec::new();

        while let Some((&(deadline, executor), _)) = self.deadlines.first_key_value() {
            if deadline <= now {
                self.deadlines.remove(&(deadline, executor));
                self.executor_deadlines.remove(&executor);
                due_executors.push((executor, PreemptionReasons::FAIRNESS));
            } else {
                break;
            }
        }

        let mut requests = Vec::new();
        for (executor, reasons) in due_executors {
            if let Some(residency) = self.residencies.get_mut(&executor) {
                residency.reasons.insert(reasons);
                if !residency.ticket_claimed {
                    residency.ticket_claimed = true;
                    requests.push(PreemptionRequest {
                        binding: residency.binding,
                        ticket: residency.ticket,
                        reasons: residency.reasons,
                        cpu: residency.cpu,
                    });
                }
            }
        }

        for residency in self.residencies.values_mut() {
            if !residency.reasons.is_empty() && !residency.ticket_claimed {
                residency.ticket_claimed = true;
                requests.push(PreemptionRequest {
                    binding: residency.binding,
                    ticket: residency.ticket,
                    reasons: residency.reasons,
                    cpu: residency.cpu,
                });
            }
        }

        requests
    }
}
