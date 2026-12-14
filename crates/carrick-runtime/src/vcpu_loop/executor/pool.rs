//! Persistent executor pool management, worker lifecycle coordination,
//! and carrier debug provider publication.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

use parking_lot::Mutex;

use super::backend::*;
use super::binding::*;
use super::executor_worker;
use super::probe_executor_lifecycle;
use super::settlement::*;
use crate::trap::TrapError;
use carrick_fatal::carrick_fatal;
#[cfg(test)]
use carrick_kernel::kernel::SchedulerError;
use carrick_kernel::kernel::objects::{
    ExecutionFailure, ExecutionGeneration, ExecutorId, ThreadKey,
};
use carrick_kernel::kernel::{
    ExecutorBinding, ExecutorKick, ExecutorKickToken, ExecutorRegistration, Scheduler,
};

/// How many `M`s a carrier starts.
///
/// An executor is an `M` in Go's G/M/P: a host thread owning one HVF vCPU.
/// The default is ONE `M` per guest CPU (`P`) — per vCPU the guest can run
/// threads on. Where the guest schedules its threads (EL1 plan 1d) an
/// executor is its vCPU's driver: it runs the vCPU, serves what the vCPU
/// forwards and loads the threads EL1 sends it, and waits in the guest when
/// it has none; a second `M` on the same `P` would only add a host thread
/// that competes for the same work. Measured 2026-09-24 and again for 1d
/// (`docs/superpowers/specs/2026-09-24-el1-kernel.md`, "1d"): `go build`
/// used 15-20% less carrier CPU with `M` = `P` than with host parallelism.
///
/// GMP phase 3 (`handoffp`, a blocking inline host wait lends its `P` to a
/// spare) is no longer the precondition it was recorded as: threads queued
/// on a vCPU whose executor is stuck in a host wait are stolen by idle vCPUs,
/// and completed host waits are placed on idle vCPUs, so no thread waits on
/// one `M`. The spares and the handoff that exists stay, to keep `P` vCPUs in
/// the guest while one executor blocks.
///
/// `CARRICK_BOUND_EXECUTORS=<n>` is the exact bisection hatch. The effective
/// bound count must cover every scheduler CPU or pool startup fails; spares
/// cannot supply a CPU that has no bound executor.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ExecutorPoolConfig {
    /// `M`s bound to a guest CPU, round-robin. Several may share one `P`.
    pub bound_workers: usize,
    /// Spare `M`s beyond the bound set.
    pub spare_executors: usize,
    pub vcpu_ceiling: usize,
    pub reserve: usize,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::thiserror::Error,
)]
pub enum ExecutorPoolConfigError {
    #[error("the backend reports zero available vCPUs")]
    ZeroVcpuCeiling,
    #[error(
        "{bound_workers} bound executors cannot serve {guest_cpus} guest CPUs; increase CARRICK_BOUND_EXECUTORS and the backend vCPU budget or select a smaller scheduling policy"
    )]
    InsufficientBoundWorkers {
        bound_workers: usize,
        guest_cpus: usize,
    },
}

impl ExecutorPoolConfig {
    fn available(self) -> Result<usize, ExecutorPoolConfigError> {
        if self.vcpu_ceiling == 0 {
            return Err(ExecutorPoolConfigError::ZeroVcpuCeiling);
        }
        Ok(self.vcpu_ceiling.saturating_sub(self.reserve))
    }

    /// `M`s bound to a guest CPU, limited by the available backend budget.
    /// Pool admission rejects a count that cannot serve every scheduler CPU.
    pub fn bound_worker_count(self) -> Result<usize, ExecutorPoolConfigError> {
        Ok(self.bound_workers.max(1).min(self.available()?))
    }

    /// Preserve the policy's CPU surface: reject an unservable topology rather
    /// than silently changing `nproc` or the meaning of an affinity mask.
    fn validate_guest_cpus(self, guest_cpus: usize) -> Result<(), ExecutorPoolConfigError> {
        let bound_workers = self.bound_worker_count()?;
        if bound_workers < guest_cpus {
            return Err(ExecutorPoolConfigError::InsufficientBoundWorkers {
                bound_workers,
                guest_cpus,
            });
        }
        Ok(())
    }

    /// Spare `M`s, after the bound set has taken its share of the vCPU
    /// budget. Bounded by the backend's ceiling, never by the request alone.
    pub fn spare_worker_count(self) -> Result<usize, ExecutorPoolConfigError> {
        let remaining = self.available()?.saturating_sub(self.bound_worker_count()?);
        Ok(self.spare_executors.min(remaining))
    }

    pub fn executor_count(self) -> Result<usize, ExecutorPoolConfigError> {
        Ok(self.bound_worker_count()? + self.spare_worker_count()?)
    }
}

/// `M`s bound to a guest CPU: one per guest CPU (see [`ExecutorPoolConfig`]),
/// with `CARRICK_BOUND_EXECUTORS=<n>` as the exact bisection hatch. The
/// backend's vCPU ceiling is the real bound; this is only the request.
/// Startup rejects a capped count below the installed policy's CPU count.
pub fn configured_bound_executors(guest_cpus: usize) -> usize {
    bound_executors_from_value(
        guest_cpus,
        ::std::env::var("CARRICK_BOUND_EXECUTORS").ok().as_deref(),
    )
}

pub(super) fn bound_executors_from_value(guest_cpus: usize, value: Option<&str>) -> usize {
    let default = guest_cpus.max(1);
    value
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(default)
        .max(1)
}

/// Spare `M`s to start beyond the bound set.
///
/// `2 x nproc` per the design, with `CARRICK_SPARE_EXECUTORS=` as the exact
/// hatch (`=0` disables spares for bisection). The backend's vCPU ceiling is
/// the real bound; this is only the request.
pub fn configured_spare_executors(guest_cpus: usize) -> usize {
    spare_executors_from_value(
        guest_cpus,
        ::std::env::var("CARRICK_SPARE_EXECUTORS").ok().as_deref(),
    )
}

pub(super) fn spare_executors_from_value(guest_cpus: usize, value: Option<&str>) -> usize {
    value
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(2 * guest_cpus)
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub enum ExecutorPoolEvent {
    Created,
    AuditPassed,
    Claimed {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    Loaded {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    InvalidatedAsid {
        generation: u64,
    },
    TopologyRetrying {
        operation: carrick_observability::probes::HvpatchTopologyOperation,
    },
    OrdinarySyscall {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    KickDelivered {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    Saved {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    SettledBlocked {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    SettledRunnable {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    SettledExited {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    DiscardedRow {
        thread: ThreadKey,
        row_generation: ExecutionGeneration,
        observed_state: String,
        reason: String,
    },
    Failed {
        thread: ThreadKey,
        generation: ExecutionGeneration,
    },
    Destroyed,
    Joined,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct ExecutorPoolReceipt {
    pub sequence: u64,
    pub executor: ExecutorId,
    pub event: ExecutorPoolEvent,
}

#[derive(::core::fmt::Debug, ::core::default::Default)]
struct ReceiptState {
    next_sequence: u64,
    /// Bounded window of the most recent receipts. Unbounded growth turned
    /// a syscall-churn livelock (setidthreadchurn: ~10^5 quantum events/s)
    /// into a memory leak; the window still holds far more history than any
    /// diagnosis has needed (the debug table reads the last 500).
    events: std::collections::VecDeque<ExecutorPoolReceipt>,
    /// Lifetime lifecycle counters, exact regardless of window eviction —
    /// the pool shutdown report MUST NOT count by scanning the window.
    created: usize,
    destroyed: usize,
}

/// Retained receipt-window capacity (see [`ReceiptState::events`]).
const RECEIPT_WINDOW: usize = 4096;

#[derive(::core::fmt::Debug, ::core::default::Default)]
pub(crate) struct ReceiptLog(Mutex<ReceiptState>);

impl ReceiptLog {
    pub(crate) fn record(&self, executor: ExecutorId, event: ExecutorPoolEvent) {
        let mut state = self.0.lock();
        state.next_sequence = state.next_sequence.checked_add(1).unwrap_or_else(|| {
            carrick_fatal!(
                "vcpu_loop::executor_receipt_log",
                "executor receipt log sequence counter overflow: executor_id={:?}",
                executor
            );
        });
        let sequence = state.next_sequence;
        match event {
            ExecutorPoolEvent::Created => state.created += 1,
            ExecutorPoolEvent::Destroyed => state.destroyed += 1,
            _ => {}
        }
        state.events.push_back(ExecutorPoolReceipt {
            sequence,
            executor,
            event,
        });
        while state.events.len() > RECEIPT_WINDOW {
            state.events.pop_front();
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<ExecutorPoolReceipt> {
        self.0.lock().events.iter().cloned().collect()
    }

    /// Exact lifetime (created, destroyed) counts, independent of the
    /// bounded receipt window.
    pub(crate) fn lifecycle_counts(&self) -> (usize, usize) {
        let state = self.0.lock();
        (state.created, state.destroyed)
    }
}

impl carrick_kernel::kernel::scheduler::DiscardRecorder for ReceiptLog {
    fn record_discard(
        &self,
        executor: ExecutorId,
        thread: ThreadKey,
        row_generation: ExecutionGeneration,
        observed_state: String,
        reason: String,
    ) {
        self.record(
            executor,
            ExecutorPoolEvent::DiscardedRow {
                thread,
                row_generation,
                observed_state,
                reason,
            },
        );
    }
}

/// The destination owned by one executor wait. A zone mailbox follows its
/// current lease, while a physical idle lane uses the worker's hardware route.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub(crate) enum GuestIdleTarget {
    Physical,
    Zone(carrick_el1_abi::SlotId),
}

/// Keeps the wake destination published until this exact idle entry ends.
/// Teardown synchronizes with delivery before the executor can change leases.
#[must_use]
pub(crate) struct GuestIdleWait<'a>(&'a WorkerKick);

impl Drop for GuestIdleWait<'_> {
    fn drop(&mut self) {
        *self.0.guest_idle.lock() = None;
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub(super) enum EntryWaitVenue {
    Loaded,
    Idle,
    /// An occupied physical idle lease waiting only for its admission holder.
    OwedIdle,
}

/// Host-side wake route while a physical entry is refused. It is separate
/// from the vCPU arm, which must be disarmed before the worker can wait.
pub(super) struct EntryWake<'a> {
    worker: &'a WorkerKick,
    pub(super) notify: Arc<mpsc::SyncSender<()>>,
    receive: mpsc::Receiver<()>,
}

impl EntryWake<'_> {
    pub(super) fn wait(&self) {
        // The worker retains the sender until this guard is dropped.
        let _ = self.receive.recv();
    }
}

impl Drop for EntryWake<'_> {
    fn drop(&mut self) {
        *self.worker.entry_wait.lock() = None;
    }
}

/// Pool-level test callback invoked right after a worker publishes its guest
/// idle target (`None` for physical idle, `Some(slot)` for an EL1 zone slot).
#[doc(hidden)]
#[cfg(any(test, feature = "carrier-pool-test-control"))]
pub type GuestIdleEnterHook =
    Arc<dyn Fn(&Arc<Scheduler>, Option<carrick_el1_abi::SlotId>) + Send + Sync + 'static>;

/// Pool-level test callback invoked after `wake_from_guest_idle` delivers its
/// hardware or slot kick to an active guest-idle waiter.
#[doc(hidden)]
#[cfg(any(test, feature = "carrier-pool-test-control"))]
pub type GuestIdleWokenHook = Arc<dyn Fn() + Send + Sync + 'static>;

/// Guest-idle pause/handoff hooks for `ExecutorPool` test control.
#[doc(hidden)]
#[cfg(any(test, feature = "carrier-pool-test-control"))]
#[derive(::core::clone::Clone, ::core::default::Default)]
pub struct GuestIdleTestHooks {
    pub on_enter: Option<GuestIdleEnterHook>,
    pub on_woken: Option<GuestIdleWokenHook>,
}

pub(crate) struct WorkerKick {
    pub(crate) binding: Mutex<Option<ExecutorBinding>>,
    pub(crate) hardware: Mutex<Option<ExactHardwareKick>>,
    pub(crate) need_resched: AtomicBool,
    pub(crate) run_state: Arc<carrick_hal::vcpu_run::VcpuRunState>,
    /// The executor waits for work in the guest's scheduler (EL1 plan 1d):
    /// a scheduler wake reaches it by forcing its vCPU out.
    guest_idle: Mutex<Option<GuestIdleTarget>>,
    entry_wait: Mutex<Option<(EntryWaitVenue, mpsc::SyncSender<()>)>>,
    receipts: Arc<ReceiptLog>,
    #[cfg(test)]
    delivery_validation_gate: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    delivery_receipt_gate: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    before_guest_idle: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(any(test, feature = "carrier-pool-test-control"))]
    guest_idle_enter_hook: Mutex<Option<(Arc<Scheduler>, GuestIdleEnterHook)>>,
    #[cfg(any(test, feature = "carrier-pool-test-control"))]
    guest_idle_woken_hook: Mutex<Option<GuestIdleWokenHook>>,
}

impl std::fmt::Debug for WorkerKick {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerKick")
            .field("binding", &*self.binding.lock())
            .field("hardware_published", &self.hardware.lock().is_some())
            .field(
                "hardware_vcpu_id",
                &self.hardware.lock().as_ref().map(|kick| kick.raw_vcpu_id),
            )
            .field("need_resched", &self.need_resched.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl WorkerKick {
    pub(crate) fn new(receipts: Arc<ReceiptLog>) -> Self {
        Self {
            binding: Mutex::new(None),
            hardware: Mutex::new(None),
            need_resched: AtomicBool::new(false),
            run_state: Arc::new(carrick_hal::vcpu_run::VcpuRunState::default()),
            guest_idle: Mutex::new(None),
            entry_wait: Mutex::new(None),
            receipts,
            #[cfg(test)]
            delivery_validation_gate: Mutex::new(None),
            #[cfg(test)]
            delivery_receipt_gate: Mutex::new(None),
            #[cfg(test)]
            before_guest_idle: Mutex::new(None),
            #[cfg(any(test, feature = "carrier-pool-test-control"))]
            guest_idle_enter_hook: Mutex::new(None),
            #[cfg(any(test, feature = "carrier-pool-test-control"))]
            guest_idle_woken_hook: Mutex::new(None),
        }
    }

    pub(crate) fn publish_hardware(&self, hardware: ExactHardwareKick) -> bool {
        if !hardware.is_current_owner() || self.hardware.lock().is_some() {
            return false;
        }
        *self.hardware.lock() = Some(hardware);
        if self.need_resched.load(Ordering::Acquire)
            && let Some(hardware) = self.hardware.lock().as_ref()
        {
            hardware.handle.kick();
        }
        true
    }

    pub(crate) fn audit_hardware(&self, observed: &ExactHardwareKick) -> Result<(), TrapError> {
        if !observed.is_current_owner() {
            return Err(TrapError::Hypervisor(
                "hardware kick moved off its exact Mach owner".to_owned(),
            ));
        }
        let hardware = self.hardware.lock();
        let published = hardware.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("worker hardware kick was never published".to_owned())
        })?;
        if published.raw_vcpu_id != observed.raw_vcpu_id
            || published.owner_thread_port != observed.owner_thread_port
        {
            return Err(TrapError::Hypervisor(
                "worker hardware kick identity mismatched its created vCPU".to_owned(),
            ));
        }
        Ok(())
    }

    /// Force the worker out of any guest run it is in when the pool shuts
    /// down. A guest that halts in-zone (a parent in `wait4` whose child the
    /// run already failed) never exits on its own, so the join would wait
    /// forever. The executor-wide run state covers pre-entry shutdown; physical
    /// entry also checks it inside backend re-entry loops. The final entry gap
    /// still requires a latched backend kick (signed HVF qualification).
    ///
    /// A worker waiting in the guest's scheduler gets durable host work on
    /// its zone slot before the kick, exactly as a scheduler wake does
    /// (`wake_from_guest_idle`): the vCPU may be running a native thread at
    /// EL0 there, and only published host work makes the guest scheduler
    /// leave for the executor (#900). The hardware kick follows only for a published physical entry.
    pub(crate) fn interrupt_for_shutdown(&self) {
        // Serialize with bind/unbind's reschedule clearing. They may consume
        // fairness requests, but cannot clear a newly published shutdown kick.
        let _binding = self.binding.lock();
        self.need_resched.store(true, Ordering::Release);
        let guest_idle = self.guest_idle.lock();
        // Publish current-mailbox work even if this worker has not entered yet.
        // The hardware exit is only an accelerator for a published entry.
        if let Some(GuestIdleTarget::Zone(slot)) = *guest_idle {
            carrick_el1_abi::mark_pending_host_work(usize::from(slot.raw()));
        }
        self.run_state.request_shutdown(|| {
            if let Some(hardware) = self.hardware.lock().as_ref() {
                hardware.handle.kick();
            }
        });
        drop(guest_idle);
        self.wake_entry_wait(true);
    }

    /// Make a pending host signal observable to this worker (#3258). A
    /// worker waiting in the guest's scheduler gets durable host work on its
    /// zone slot first, exactly as a scheduler wake does; a worker in a
    /// loaded or physical run gets its armed hardware kick, which latches
    /// for the next entry. Either way its next boundary publishes the
    /// signal through the loaded lane's ingress. A worker in host code needs
    /// nothing: it reaches that boundary on its own.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    pub(crate) fn interrupt_for_host_signal(&self) {
        let guest_idle = self.guest_idle.lock();
        if let Some(GuestIdleTarget::Zone(slot)) = *guest_idle {
            carrick_kernel::el1_zone::kick_slot(slot);
        }
        // The zone marks durable work, but KVM has no registered slot kicker:
        // the loaded carrier still needs its exact hardware exit.
        if let Some(hardware) = self.hardware.lock().as_ref() {
            // Published before the kick, so the kicked worker's exit always
            // follows it: the pump's delivery identity for #4010's witness.
            #[cfg(feature = "carrier-pool-test-control")]
            tracing::trace!(
                target: "carrick::host_signal_kick",
                vcpu = hardware.raw_vcpu_id,
                physical_idle = matches!(*guest_idle, Some(GuestIdleTarget::Physical)),
                "host signal pump kicked a worker's hardware run"
            );
            hardware.handle.kick();
        }
        drop(guest_idle);
    }

    pub(super) fn publish_entry_wait(&self, venue: EntryWaitVenue) -> EntryWake<'_> {
        let (send, receive) = mpsc::sync_channel(1);
        *self.entry_wait.lock() = Some((venue, send.clone()));
        #[cfg(feature = "carrier-pool-test-control")]
        {
            let vcpu = self
                .hardware
                .lock()
                .as_ref()
                .map_or(u64::MAX, |kick| kick.raw_vcpu_id);
            tracing::trace!(
                target: "carrick::entry_wait",
                venue = ?venue,
                vcpu,
                "entry wait published"
            );
        }
        EntryWake {
            worker: self,
            notify: Arc::new(send),
            receive,
        }
    }

    fn wake_entry_wait(&self, shutdown: bool) {
        if let Some((venue, send)) = &*self.entry_wait.lock()
            && (shutdown || matches!(venue, EntryWaitVenue::Idle))
        {
            let _ = send.try_send(());
        }
    }

    pub(crate) fn is_shutdown_interrupted(&self) -> bool {
        self.run_state.shutdown_requested()
    }

    /// Publish the destination before the final host queue scan. A publisher
    /// either finds this wait under the same lock, or queued its row before
    /// the executor's scan. The guard removes the destination on every exit.
    pub(crate) fn enter_guest_idle(&self, target: GuestIdleTarget) -> GuestIdleWait<'_> {
        #[cfg(test)]
        {
            let before = self.before_guest_idle.lock().take();
            if let Some(before) = before {
                before();
            }
        }
        *self.guest_idle.lock() = Some(target);
        let wait = GuestIdleWait(self);
        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        let enter_hook = self.guest_idle_enter_hook.lock().clone();
        // The callback runs with the hook mutex released: it may kick this
        // worker, which must not re-enter a held lock.
        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        if let Some((scheduler, hook)) = enter_hook {
            let zone_slot = match target {
                GuestIdleTarget::Physical => None,
                GuestIdleTarget::Zone(slot) => Some(slot),
            };
            hook(&scheduler, zone_slot);
        }
        wait
    }

    #[cfg(any(test, feature = "carrier-pool-test-control"))]
    pub(crate) fn install_guest_idle_hooks(
        &self,
        scheduler: &Arc<Scheduler>,
        hooks: &GuestIdleTestHooks,
    ) {
        *self.guest_idle_enter_hook.lock() = hooks
            .on_enter
            .as_ref()
            .map(|hook| (Arc::clone(scheduler), Arc::clone(hook)));
        *self.guest_idle_woken_hook.lock() = hooks.on_woken.clone();
    }

    #[cfg(test)]
    pub(crate) fn install_before_guest_idle(&self, before: impl FnOnce() + Send + 'static) {
        *self.before_guest_idle.lock() = Some(Box::new(before));
    }

    #[cfg(test)]
    pub(crate) fn install_delivery_validation_gate(&self, gate: Arc<std::sync::Barrier>) {
        *self.delivery_validation_gate.lock() = Some(gate);
    }

    #[cfg(test)]
    pub(crate) fn install_delivery_receipt_gate(&self, gate: Arc<std::sync::Barrier>) {
        *self.delivery_receipt_gate.lock() = Some(gate);
    }
}

impl ExecutorKick for WorkerKick {
    fn try_bind(&self, binding: ExecutorBinding) -> bool {
        let mut current = self.binding.lock();
        if current.is_some() {
            return false;
        }
        if !self.run_state.shutdown_requested() {
            self.need_resched.store(false, Ordering::Release);
        }
        *current = Some(binding);
        true
    }

    fn unbind(&self, binding: ExecutorBinding) {
        let mut current = self.binding.lock();
        if *current == Some(binding) {
            *current = None;
            if !self.run_state.shutdown_requested() {
                self.need_resched.store(false, Ordering::Release);
            }
        }
    }

    fn rebind_exact_with(
        &self,
        predecessor: ExecutorBinding,
        successor: ExecutorBinding,
        publish: &mut dyn FnMut() -> bool,
    ) -> bool {
        let mut current = self.binding.lock();
        if *current != Some(predecessor) || predecessor.executor() != successor.executor() {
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
        if *current != Some(token.binding()) {
            return false;
        }
        #[cfg(test)]
        if let Some(gate) = self.delivery_validation_gate.lock().clone() {
            gate.wait();
            gate.wait();
        }
        self.need_resched.store(true, Ordering::Release);
        if let Some(hardware) = self.hardware.lock().as_ref() {
            hardware.handle.kick();
        }
        #[cfg(test)]
        if let Some(gate) = self.delivery_receipt_gate.lock().clone() {
            gate.wait();
            gate.wait();
        }
        self.receipts.record(
            token.executor(),
            ExecutorPoolEvent::KickDelivered {
                thread: token.thread(),
                generation: token.generation(),
            },
        );
        drop(current);
        true
    }

    fn current_binding(&self) -> Option<ExecutorBinding> {
        *self.binding.lock()
    }

    fn host_wait_began(&self) {
        // The hooks run on the executor's own thread, inside its quantum.
        super::backend::step_away_from_driven_zone_slot();
    }

    fn host_wait_ended(&self) {
        if let Some((slot, driver)) = super::backend::driven_zone_slot() {
            carrick_kernel::el1_zone::come_back_to_slot(slot, driver);
        }
    }

    fn parking_spare(&self) {
        // On the executor's own thread, from the run queue's spare park.
        super::backend::leave_driven_zone_slot();
    }

    fn wake_from_guest_idle(&self) {
        self.wake_entry_wait(false);
        // Keep the wait's ownership through delivery: its mailbox cannot be
        // retired or replaced while a wake still targets it. Zone kicks mark
        // durable work on the current mailbox before the physical interrupt,
        // including when the interrupt precedes effective guest entry.
        #[cfg_attr(
            not(any(test, feature = "carrier-pool-test-control")),
            allow(unused_variables)
        )]
        let woke_idle = match *self.guest_idle.lock() {
            Some(GuestIdleTarget::Zone(slot)) => {
                carrick_kernel::el1_zone::kick_slot(slot);
                true
            }
            Some(GuestIdleTarget::Physical) => {
                if let Some(hardware) = self.hardware.lock().as_ref() {
                    hardware.handle.kick();
                }
                true
            }
            None => false,
        };
        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        let woken_hook = self.guest_idle_woken_hook.lock().clone();
        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        if woke_idle && let Some(woken) = woken_hook {
            woken();
        }
    }

    fn debug_need_resched(&self) -> Option<bool> {
        Some(self.need_resched.load(Ordering::Acquire))
    }

    fn debug_hardware_kick_published(&self) -> Option<bool> {
        Some(self.hardware.lock().is_some())
    }
}

#[derive(::core::fmt::Debug)]
pub(crate) enum WorkerCommand {
    Initialize,
    Run,
    Stop,
}

#[derive(::core::fmt::Debug)]
pub(crate) struct StartupStatus {
    pub(crate) index: usize,
    pub(crate) error: Option<String>,
    pub(crate) executor: Option<ExecutorId>,
    pub(crate) kick: Option<Arc<WorkerKick>>,
}

#[derive(::core::fmt::Debug)]
pub(crate) struct WorkerOutcome {
    pub(crate) executor: Option<ExecutorId>,
    pub(crate) failure: Option<String>,
    pub(crate) retired: bool,
}

#[derive(::core::fmt::Debug)]
struct WorkerHandle {
    command: mpsc::Sender<WorkerCommand>,
    join: JoinHandle<WorkerOutcome>,
    executor: Option<ExecutorId>,
    kick: Option<Arc<WorkerKick>>,
}

#[derive(::core::fmt::Debug)]
pub(crate) struct WorkerChannels {
    pub(crate) commands: mpsc::Receiver<WorkerCommand>,
    pub(crate) startup: mpsc::Sender<StartupStatus>,
}

pub(crate) struct WorkerRuntime<'a> {
    /// The worker's pool slot, as its death names it.
    pub(crate) worker: usize,
    pub(crate) registration: &'a ExecutorRegistration,
    pub(crate) kick: &'a Arc<WorkerKick>,
    pub(crate) boundary: &'a WorkerBoundaryAudit,
    pub(crate) receipts: &'a Arc<ReceiptLog>,
    pub(crate) control: &'a PoolControl,
}

#[derive(::core::fmt::Debug)]
pub(crate) struct PoolControl {
    usable_workers: std::sync::atomic::AtomicUsize,
    pub(crate) wait_service: carrick_kernel::kernel::continuation::CarrierWaitService,
    /// Set once pool shutdown (or startup rollback) begins. A worker that
    /// faulted after its startup keeps its idle vCPU until then: every vCPU
    /// lives for its VM's life (EL1 plan 1a D2).
    shutdown_begun: Mutex<bool>,
    shutdown_changed: parking_lot::Condvar,
}

impl PoolControl {
    fn new(workers: usize, scheduler: Arc<Scheduler>) -> Self {
        let wait_service = carrick_kernel::kernel::continuation::CarrierWaitService::new(scheduler);
        // Native members' host-socket waits share this one carrier reactor
        // (#231): no second readiness thread.
        wait_service.serve_host_readiness();
        Self {
            usable_workers: std::sync::atomic::AtomicUsize::new(workers),
            wait_service,
            shutdown_begun: Mutex::new(false),
            shutdown_changed: parking_lot::Condvar::new(),
        }
    }

    pub(crate) fn begin_shutdown(&self) {
        *self.shutdown_begun.lock() = true;
        self.shutdown_changed.notify_all();
    }

    /// Block a faulted worker, holding its idle vCPU, until pool shutdown.
    pub(crate) fn wait_for_shutdown(&self) {
        let mut begun = self.shutdown_begun.lock();
        while !*begun {
            self.shutdown_changed.wait(&mut begun);
        }
    }

    pub(crate) fn retire_failed_worker(&self) -> bool {
        self.usable_workers.fetch_sub(1, Ordering::AcqRel) == 1
    }

    /// Retire an address space's ASID generation: one broadcast `TLBI
    /// ASIDE1IS` on this executor's own idle vCPU reaches every PE of the
    /// VM, whichever vCPUs ever ran the address space. By retirement no task
    /// of it is left, so no vCPU occupies it or can load it again (the
    /// generation refuses loads); vCPUs that last ran it switch TTBR0 before
    /// they run anything. A generation no load ever installed needs none.
    pub(crate) fn invalidate_after_exec<E: PersistentExecutor>(
        &self,
        retirement: &crate::hvpatch::Stage1MmRetirement,
        current: ExecutorId,
        backend: &mut E,
        boundary: &WorkerBoundaryAudit,
        receipts: &ReceiptLog,
    ) -> Result<(), String> {
        // Guest EL1 may have installed the address space on vCPUs itself:
        // they are out of it (and its entry freed) before the ASID's
        // translations are invalidated for reuse.
        retirement.retire_address_space();
        if !retirement.needs_invalidation() {
            return Ok(());
        }
        let generation = retirement.asid_generation();
        boundary
            .audit_runtime(backend)
            .map_err(|error| error.to_string())?;
        backend
            .invalidate_asid(generation)
            .map_err(|error| error.to_string())?;
        receipts.record(
            current,
            ExecutorPoolEvent::InvalidatedAsid {
                generation: generation.generation(),
            },
        );
        probe_executor_lifecycle(
            current,
            crate::probes::HvpatchExecutorLifecyclePhase::InvalidateAsid,
            None,
            None,
            generation.generation(),
        );
        retirement
            .acknowledge(crate::hvpatch::BroadcastInvalidation::completed(generation))
            .map_err(|error| error.to_string())
    }
}

struct HvpatchKernelDebugAuxProvider {
    scheduler: Arc<Scheduler>,
    receipts: Arc<ReceiptLog>,
}

impl HvpatchKernelDebugAuxProvider {
    fn new(scheduler: Arc<Scheduler>, receipts: Arc<ReceiptLog>) -> Self {
        Self {
            scheduler,
            receipts,
        }
    }
}

impl carrick_kernel::kernel::debug::KernelDebugAuxProvider for HvpatchKernelDebugAuxProvider {
    fn scheduler_rows(&self) -> Vec<carrick_kernel::kernel::debug::DebugSchedulerRow> {
        let summary = self.scheduler.scheduler_summary();
        vec![carrick_kernel::kernel::debug::DebugSchedulerRow {
            host_wait: summary.host_wait.map(Into::into),
            lifecycle: summary.lifecycle,
            queued_len: summary.queued_len,
            claimed: summary.claimed,
            waiters: summary.waiters.exact(),
            run_queue_locked: summary.waiters.is_run_queue_locked(),
            control_epoch: summary.control_epoch,
            need_resched: summary.need_resched,
            snapshot_count: summary.snapshot_count,
            residencies: summary.residencies,
            host_queued: Some(summary.host_queued),
            zone_held: summary.zone_held,
        }]
    }

    fn run_queue_rows(&self) -> Vec<carrick_kernel::kernel::debug::DebugRunQueueRow> {
        let rows = self.scheduler.snapshot_run_queue_rows();
        rows.into_iter()
            .enumerate()
            .map(|(position, (thread, generation, closing_authorized))| {
                carrick_kernel::kernel::debug::DebugRunQueueRow {
                    position,
                    thread: carrick_kernel::kernel::debug::dto::thread_key(thread),
                    generation: generation.raw(),
                    closing_authorized,
                }
            })
            .collect()
    }

    fn executor_rows(&self) -> Vec<carrick_kernel::kernel::debug::DebugExecutorRow> {
        let entries = self.scheduler.snapshot_executor_entries();
        entries
            .into_iter()
            .map(
                |(
                    id,
                    binding,
                    control_observation_epoch,
                    close_observation_epoch,
                    need_resched,
                    hardware_kick_published,
                )| {
                    carrick_kernel::kernel::debug::DebugExecutorRow {
                        id: id.raw(),
                        epoch: binding.as_ref().map(|b| b.executor_epoch()),
                        current_binding: binding.map(|b| {
                            carrick_kernel::kernel::debug::DebugExecutorBindingRow {
                                thread: carrick_kernel::kernel::debug::dto::thread_key(b.thread()),
                                generation: b.generation().raw(),
                            }
                        }),
                        control_observation_epoch,
                        close_observation_epoch,
                        pending_commands: None,
                        need_resched,
                        hardware_kick_published,
                    }
                },
            )
            .collect()
    }

    fn executor_receipt_rows(
        &self,
    ) -> (
        Vec<carrick_kernel::kernel::debug::DebugExecutorReceiptRow>,
        Option<carrick_kernel::kernel::debug::DebugExecutorReceiptSummary>,
    ) {
        let receipts = self.receipts.snapshot();
        let total = receipts.len();
        let start = total.saturating_sub(500);
        let slice = &receipts[start..];
        let returned = slice.len();
        let rows = slice
            .iter()
            .map(|r| {
                let (event_name, thread, generation, observed_state, reason) = match &r.event {
                    ExecutorPoolEvent::Created => ("Created", None, None, None, None),
                    ExecutorPoolEvent::AuditPassed => ("AuditPassed", None, None, None, None),
                    ExecutorPoolEvent::Claimed { thread, generation } => (
                        "Claimed",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::Loaded { thread, generation } => (
                        "Loaded",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::InvalidatedAsid { generation } => {
                        ("InvalidatedAsid", None, Some(*generation), None, None)
                    }
                    ExecutorPoolEvent::OrdinarySyscall { thread, generation } => (
                        "OrdinarySyscall",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::KickDelivered { thread, generation } => (
                        "KickDelivered",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::Saved { thread, generation } => (
                        "Saved",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::SettledBlocked { thread, generation } => (
                        "SettledBlocked",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::SettledRunnable { thread, generation } => (
                        "SettledRunnable",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::SettledExited { thread, generation } => (
                        "SettledExited",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::DiscardedRow {
                        thread,
                        row_generation,
                        observed_state,
                        reason,
                    } => (
                        "DiscardedRow",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(row_generation.raw()),
                        Some(observed_state.clone()),
                        Some(reason.clone()),
                    ),
                    ExecutorPoolEvent::Failed { thread, generation } => (
                        "Failed",
                        Some(carrick_kernel::kernel::debug::dto::thread_key(*thread)),
                        Some(generation.raw()),
                        None,
                        None,
                    ),
                    ExecutorPoolEvent::Destroyed => ("Destroyed", None, None, None, None),
                    ExecutorPoolEvent::Joined => ("Joined", None, None, None, None),
                    ExecutorPoolEvent::TopologyRetrying { .. } => {
                        ("TopologyRetrying", None, None, None, None)
                    }
                };
                carrick_kernel::kernel::debug::DebugExecutorReceiptRow {
                    sequence: r.sequence,
                    executor: r.executor.raw(),
                    event: event_name.to_owned(),
                    thread,
                    generation,
                    observed_state,
                    reason,
                }
            })
            .collect();
        let summary = Some(carrick_kernel::kernel::debug::DebugExecutorReceiptSummary {
            total,
            returned,
            message: format!("showing last {returned} of {total} receipts"),
        });
        (rows, summary)
    }
}

pub(crate) struct ExecutorPool<F, R>
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    scheduler: Arc<Scheduler>,
    driver: super::preemption::PreemptionDriver,
    handles: Vec<WorkerHandle>,
    receipts: Arc<ReceiptLog>,
    _factory: std::marker::PhantomData<F>,
    resolver: Arc<R>,
    _debug_aux_provider: Arc<dyn carrick_kernel::kernel::debug::KernelDebugAuxProvider>,
    debug_aux_registration: carrick_kernel::kernel::core::DebugAuxProviderRegistration,
    pub(crate) control: Arc<PoolControl>,
    #[cfg(test)]
    skip_shutdown_kick: bool,
}

struct DebugAuxProviderPublication {
    kernel: Arc<carrick_kernel::kernel::Kernel>,
    registration: Option<carrick_kernel::kernel::core::DebugAuxProviderRegistration>,
}

impl DebugAuxProviderPublication {
    fn new(
        kernel: Arc<carrick_kernel::kernel::Kernel>,
        registration: carrick_kernel::kernel::core::DebugAuxProviderRegistration,
    ) -> Self {
        Self {
            kernel,
            registration: Some(registration),
        }
    }

    fn commit(mut self) -> carrick_kernel::kernel::core::DebugAuxProviderRegistration {
        self.registration
            .take()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::debug_aux_publication",
                    "committing a debug-provider publication after its exact registration was already consumed"
                );
            })
    }
}

impl Drop for DebugAuxProviderPublication {
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take() {
            self.kernel.unregister_debug_aux_provider(registration);
        }
    }
}

impl<F, R> std::fmt::Debug for ExecutorPool<F, R>
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutorPool")
            .field("workers", &self.handles.len())
            .finish_non_exhaustive()
    }
}

#[derive(::core::fmt::Debug, ::thiserror::Error)]
#[error("persistent executor pool startup failed: {message}")]
pub struct ExecutorPoolStartError {
    configured_workers: usize,
    message: String,
    driver_error: Option<carrick_kernel::kernel::PreemptionDriverError>,
    config_error: Option<ExecutorPoolConfigError>,
}

impl ExecutorPoolStartError {
    pub const fn configured_workers(&self) -> usize {
        self.configured_workers
    }

    pub const fn config_error(&self) -> Option<&ExecutorPoolConfigError> {
        self.config_error.as_ref()
    }

    pub fn driver_error(&self) -> Option<&carrick_kernel::kernel::PreemptionDriverError> {
        self.driver_error.as_ref()
    }
}

#[derive(::core::fmt::Debug)]
pub struct ExecutorPoolReport {
    events: Vec<ExecutorPoolReceipt>,
    created: usize,
    destroyed: usize,
    joined: usize,
    fair_preemption_enabled: bool,
}

impl ExecutorPoolReport {
    pub const fn created(&self) -> usize {
        self.created
    }

    pub const fn destroyed(&self) -> usize {
        self.destroyed
    }

    pub const fn joined(&self) -> usize {
        self.joined
    }

    pub const fn fair_preemption_enabled(&self) -> bool {
        self.fair_preemption_enabled
    }

    pub fn events(&self) -> &[ExecutorPoolReceipt] {
        &self.events
    }
}

#[derive(::core::fmt::Debug, ::thiserror::Error)]
#[error("persistent executor pool shutdown failed: {message}")]
pub struct ExecutorPoolShutdownError {
    report: ExecutorPoolReport,
    retired_workers: usize,
    message: String,
}

impl ExecutorPoolShutdownError {
    pub const fn retired_workers(&self) -> usize {
        self.retired_workers
    }

    pub const fn report(&self) -> &ExecutorPoolReport {
        &self.report
    }
}

/// A started pool that is stopped and joined wherever its driver leaves
/// scope: an early return or an unwind between [`ExecutorPool::start`] and
/// the driver's own stop would otherwise detach the workers (a dropped
/// `JoinHandle`) while they still hold their seats.
#[allow(
    dead_code,
    reason = "the soft A64 root driver is its first adopter; a host that does not build it has none"
)]
pub(crate) struct ExecutorPoolScope<F, R>(Option<ExecutorPool<F, R>>)
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >;

impl<F, R> ExecutorPoolScope<F, R>
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    #[allow(
        dead_code,
        reason = "the soft A64 root driver is its first adopter; a host that does not build it has none"
    )]
    pub const fn new(pool: ExecutorPool<F, R>) -> Self {
        Self(Some(pool))
    }

    /// Stop and join the pool now ([`ExecutorPool::shutdown`]). `None`: it
    /// was already stopped.
    pub fn stop(&mut self) -> Option<Result<ExecutorPoolReport, ExecutorPoolShutdownError>> {
        self.0.take().map(ExecutorPool::shutdown)
    }
}

impl<F, R> Drop for ExecutorPoolScope<F, R>
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    fn drop(&mut self) {
        // An unwinding or failed driver: the report has no one to go to.
        let _ = self.stop();
    }
}

impl<F, R> ExecutorPool<F, R>
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    pub fn start(
        config: ExecutorPoolConfig,
        scheduler: Arc<Scheduler>,
        factory: Arc<F>,
        resolver: Arc<R>,
        audit: ExecutorBoundaryAudit,
    ) -> Result<Self, ExecutorPoolStartError> {
        // A test-control build starts every pool through the hooked entry,
        // with no hooks, so that entry has a caller on every host.
        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        {
            Self::start_with_guest_idle_hooks(config, scheduler, factory, resolver, audit, None)
        }
        #[cfg(not(any(test, feature = "carrier-pool-test-control")))]
        {
            Self::start_inner(config, scheduler, factory, resolver, audit)
        }
    }

    /// Start the pool with guest-idle pause/handoff hooks installed.
    #[doc(hidden)]
    #[cfg(any(test, feature = "carrier-pool-test-control"))]
    pub fn start_with_guest_idle_hooks(
        config: ExecutorPoolConfig,
        scheduler: Arc<Scheduler>,
        factory: Arc<F>,
        resolver: Arc<R>,
        audit: ExecutorBoundaryAudit,
        guest_idle_hooks: Option<GuestIdleTestHooks>,
    ) -> Result<Self, ExecutorPoolStartError> {
        Self::start_inner(
            config,
            scheduler,
            factory,
            resolver,
            audit,
            guest_idle_hooks,
        )
    }

    fn start_inner(
        config: ExecutorPoolConfig,
        scheduler: Arc<Scheduler>,
        factory: Arc<F>,
        resolver: Arc<R>,
        _audit: ExecutorBoundaryAudit,
        #[cfg(any(test, feature = "carrier-pool-test-control"))] guest_idle_hooks: Option<
            GuestIdleTestHooks,
        >,
    ) -> Result<Self, ExecutorPoolStartError> {
        config
            .validate_guest_cpus(scheduler.cpu_count())
            .map_err(|error| ExecutorPoolStartError {
                configured_workers: 0,
                message: error.to_string(),
                driver_error: None,
                config_error: Some(error),
            })?;
        let bound_workers =
            config
                .bound_worker_count()
                .map_err(|error| ExecutorPoolStartError {
                    configured_workers: 0,
                    message: error.to_string(),
                    driver_error: None,
                    config_error: Some(error),
                })?;
        let spare_workers =
            config
                .spare_worker_count()
                .map_err(|error| ExecutorPoolStartError {
                    configured_workers: 0,
                    message: error.to_string(),
                    driver_error: None,
                    config_error: Some(error),
                })?;
        let configured_workers = bound_workers + spare_workers;
        // The scheduler's one preemption driver is claimed before anything
        // else is published or spawned. A refusal then leaves no worker to
        // roll back: a worker that had already received `Run` parks in the
        // run queue, where a `Stop` command does not reach it. Every later
        // failure drops `driver`, which detaches it again.
        let driver = super::preemption::PreemptionDriver::start(Arc::clone(&scheduler)).map_err(
            |error| ExecutorPoolStartError {
                configured_workers,
                message: format!("preemption driver start failed: {error}"),
                driver_error: Some(error),
                config_error: None,
            },
        )?;
        resolver
            .install_scheduler(&scheduler)
            .map_err(|error| ExecutorPoolStartError {
                configured_workers,
                message: format!("install combined task resolver: {error}"),
                driver_error: None,
                config_error: None,
            })?;
        let receipts = Arc::new(ReceiptLog::default());
        let debug_aux_provider: Arc<dyn carrick_kernel::kernel::debug::KernelDebugAuxProvider> =
            Arc::new(HvpatchKernelDebugAuxProvider::new(
                Arc::clone(&scheduler),
                Arc::clone(&receipts),
            ));
        let debug_aux_publication = DebugAuxProviderPublication::new(
            Arc::clone(scheduler.kernel()),
            scheduler
                .kernel()
                .register_debug_aux_provider(&debug_aux_provider)
                .map_err(|error| ExecutorPoolStartError {
                    configured_workers,
                    message: format!("publish carrier debug provider: {error}"),
                    driver_error: None,
                    config_error: None,
                })?,
        );
        let control = Arc::new(PoolControl::new(configured_workers, Arc::clone(&scheduler)));
        let (startup_tx, startup_rx) = mpsc::channel();
        let mut handles: Vec<WorkerHandle> = Vec::with_capacity(configured_workers);
        for index in 0..configured_workers {
            // The first `bound_workers` bind a guest CPU each (the scheduler
            // assigns them round-robin); the rest are spares that park.
            let is_spare = index >= bound_workers;
            let (command_tx, command_rx) = mpsc::channel();
            let scheduler_for_worker = Arc::clone(&scheduler);
            let factory = Arc::clone(&factory);
            let resolver = Arc::clone(&resolver);
            let receipts_for_worker = Arc::clone(&receipts);
            let control_for_worker = Arc::clone(&control);
            let startup_tx = startup_tx.clone();
            let join = match std::thread::Builder::new()
                .name(format!("carrick-executor-{index}"))
                .spawn(move || {
                    executor_worker(
                        WorkerSlot { index, is_spare },
                        scheduler_for_worker,
                        factory,
                        resolver,
                        receipts_for_worker,
                        control_for_worker,
                        WorkerChannels {
                            commands: command_rx,
                            startup: startup_tx,
                        },
                    )
                }) {
                Ok(join) => join,
                Err(error) => {
                    let cleanup_failures = stop_and_join_startup(&scheduler, &control, handles);
                    let mut message = format!("worker {index} spawn failed: {error}");
                    append_failures(&mut message, cleanup_failures);
                    return Err(ExecutorPoolStartError {
                        configured_workers,
                        message,
                        driver_error: None,
                        config_error: None,
                    });
                }
            };
            handles.push(WorkerHandle {
                command: command_tx,
                join,
                executor: None,
                kick: None,
            });
        }
        drop(startup_tx);

        let mut startup_failure = None;
        for (index, handle) in handles.iter_mut().enumerate() {
            if startup_failure.is_some() {
                break;
            }
            if handle.command.send(WorkerCommand::Initialize).is_err() {
                startup_failure = Some(format!("worker {index} stopped before initialization"));
                break;
            }
            match startup_rx.recv() {
                Ok(status) if status.index == index && status.error.is_none() => {
                    handle.executor = status.executor;
                    handle.kick = status.kick;
                    if handle.executor.is_none() || handle.kick.is_none() {
                        startup_failure = Some(format!(
                            "worker {index} omitted exact executor/kick startup identity"
                        ));
                    }
                }
                Ok(status) => {
                    startup_failure = Some(status.error.unwrap_or_else(|| {
                        format!(
                            "worker startup status mismatch: expected {index}, got {}",
                            status.index
                        )
                    }));
                }
                Err(error) => startup_failure = Some(format!("startup channel failed: {error}")),
            }
        }

        if let Some(mut message) = startup_failure {
            append_failures(
                &mut message,
                stop_and_join_startup(&scheduler, &control, handles),
            );
            return Err(ExecutorPoolStartError {
                configured_workers,
                message,
                driver_error: None,
                config_error: None,
            });
        }

        #[cfg(any(test, feature = "carrier-pool-test-control"))]
        if let Some(ref hooks) = guest_idle_hooks {
            for handle in &handles {
                if let Some(ref kick) = handle.kick {
                    kick.install_guest_idle_hooks(&scheduler, hooks);
                }
            }
        }

        for handle in &handles {
            if handle.command.send(WorkerCommand::Run).is_err() {
                let mut message = "worker stopped before pool publication".to_owned();
                append_failures(
                    &mut message,
                    stop_and_join_startup(&scheduler, &control, handles),
                );
                return Err(ExecutorPoolStartError {
                    configured_workers,
                    message,
                    driver_error: None,
                    config_error: None,
                });
            }
        }

        scheduler
            .install_discard_recorder(Arc::clone(&receipts)
                as Arc<dyn carrick_kernel::kernel::scheduler::DiscardRecorder>);
        let debug_aux_registration = debug_aux_publication.commit();

        Ok(Self {
            scheduler,
            driver,
            handles,
            receipts,
            _factory: std::marker::PhantomData,
            resolver,
            _debug_aux_provider: debug_aux_provider,
            debug_aux_registration,
            control,
            #[cfg(test)]
            skip_shutdown_kick: false,
        })
    }

    /// The host signal pump's wake for this pool: every worker re-checks
    /// host pending at its next boundary. It holds the workers weakly, so a
    /// wake racing pool retirement reaches no retired worker.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    pub(crate) fn host_signal_wake(&self) -> Arc<dyn Fn() + Send + Sync> {
        let kicks: Vec<std::sync::Weak<WorkerKick>> = self
            .handles
            .iter()
            .filter_map(|handle| handle.kick.as_ref().map(Arc::downgrade))
            .collect();
        let control = Arc::downgrade(&self.control);
        Arc::new(move || {
            for kick in kicks.iter().filter_map(std::sync::Weak::upgrade) {
                kick.interrupt_for_host_signal();
            }
            if let Some(control) = control.upgrade() {
                let _ = control.wait_service.publish_host_signal();
            }
        })
    }

    #[cfg(test)]
    pub fn disable_shutdown_kick_for_test(&mut self) {
        self.skip_shutdown_kick = true;
    }

    pub fn shutdown(mut self) -> Result<ExecutorPoolReport, ExecutorPoolShutdownError> {
        self.control.begin_shutdown();
        let fair_preemption_enabled = self.driver.is_enabled();
        self.driver.shutdown();
        self.scheduler
            .kernel()
            .unregister_debug_aux_provider(self.debug_aux_registration);
        self.scheduler.close();
        #[cfg(test)]
        let kick_workers = !self.skip_shutdown_kick;
        #[cfg(not(test))]
        let kick_workers = true;
        if kick_workers {
            for kick in self
                .handles
                .iter()
                .filter_map(|handle| handle.kick.as_ref())
            {
                kick.interrupt_for_shutdown();
            }
        }
        self.scheduler.close_and_retire_unused_birth_capacity();
        let mut failures = Vec::new();
        if let Err(error) = self
            .resolver
            .cancel_dormant(&self.scheduler, ExecutionFailure::SnapshotRestoreFailed)
        {
            failures.push(format!("dormant task cancellation failed: {error}"));
        }
        let mut retired_workers = 0;
        let mut joined = 0;
        for handle in self.handles {
            match handle.join.join() {
                Ok(outcome) => {
                    joined += 1;
                    if outcome.retired {
                        retired_workers += 1;
                    }
                    if let Some(error) = outcome.failure {
                        failures.push(error);
                    }
                    if let Some(executor) = outcome.executor {
                        self.receipts.record(executor, ExecutorPoolEvent::Joined);
                    }
                }
                Err(_) => {
                    retired_workers += 1;
                    failures.push("executor worker panicked outside containment".to_owned());
                }
            }
        }
        // A task can cross Running -> Blocked after the pre-join cancellation
        // snapshot while its worker is completing save/settlement. Joined
        // workers make the generation set stable; cancel that exact successor
        // before waiting for queue closure or logical completion.
        if let Err(error) = self
            .resolver
            .cancel_dormant(&self.scheduler, ExecutionFailure::SnapshotRestoreFailed)
        {
            tracing::error!(%error, "post-join exact dormant cancellation failed");
            carrick_fatal!(
                "vcpu_loop::executor_pool",
                "post-join exact dormant cancellation failed: error={error}"
            );
        }
        // SAFETY: all executor threads have joined; no vCPU can resume a birth record.
        unsafe {
            self.scheduler
                .kernel()
                .release_thread_birth_capacity_after_executors_stop();
        }
        self.scheduler.wait_closed();
        let events = self.receipts.snapshot();
        let (created, destroyed) = self.receipts.lifecycle_counts();
        let report = ExecutorPoolReport {
            events,
            created,
            destroyed,
            joined,
            fair_preemption_enabled,
        };
        if failures.is_empty() {
            Ok(report)
        } else {
            Err(ExecutorPoolShutdownError {
                report,
                retired_workers,
                message: failures.join("; "),
            })
        }
    }

    #[cfg(test)]
    pub fn submit_root(
        &self,
        thread: Arc<carrick_kernel::kernel::Thread>,
        generation: ExecutionGeneration,
    ) -> Result<(), SchedulerError> {
        let authority = self.scheduler.admit_root(thread.key(), generation)?;
        self.resolver
            .publish_test_root(&self.scheduler, thread, authority)
    }

    #[cfg(test)]
    pub fn wait_for_event(
        &self,
        predicate: impl Fn(&ExecutorPoolEvent) -> bool,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.receipts.snapshot().iter().any(|r| predicate(&r.event)) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Err("timed out waiting for executor pool event".to_owned())
    }
}

fn stop_and_join_startup(
    scheduler: &Scheduler,
    control: &PoolControl,
    handles: Vec<WorkerHandle>,
) -> Vec<String> {
    control.begin_shutdown();
    for handle in &handles {
        let _ = handle.command.send(WorkerCommand::Stop);
    }
    // A worker that already received `Run` reads its command channel only at
    // its loop top; parked in the run queue it would never see `Stop`. The
    // control epoch bounces every executor out of the queue to that loop top,
    // and the epoch is state, not a signal: a worker that enters the queue
    // after this still observes it, so no wake is lost.
    scheduler.poke_executor_control();
    let mut failures = Vec::new();
    for handle in handles {
        match handle.join.join() {
            Ok(outcome) => {
                if let Some(failure) = outcome.failure {
                    failures.push(failure);
                }
            }
            Err(_) => failures.push("executor worker panicked during startup rollback".to_owned()),
        }
    }
    failures
}

fn append_failures(message: &mut String, failures: Vec<String>) {
    for failure in failures {
        message.push_str("; ");
        message.push_str(&failure);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_entry_wait_observes_shutdown_and_idle_queue_wakes() {
        let worker = WorkerKick::new(Arc::new(ReceiptLog::default()));
        let loaded = worker.publish_entry_wait(EntryWaitVenue::Loaded);
        worker.wake_from_guest_idle();
        assert_eq!(
            loaded.receive.try_recv(),
            Err(mpsc::TryRecvError::Empty),
            "idle queue work must not wake a loaded admission wait"
        );
        worker.interrupt_for_shutdown();
        assert_eq!(loaded.receive.try_recv(), Ok(()));
        drop(loaded);

        // A new worker has no shutdown latch or publication from the first.
        let worker = WorkerKick::new(Arc::new(ReceiptLog::default()));
        let idle = worker.publish_entry_wait(EntryWaitVenue::Idle);
        worker.wake_from_guest_idle();
        assert_eq!(idle.receive.try_recv(), Ok(()));
        worker.interrupt_for_shutdown();
        assert_eq!(idle.receive.try_recv(), Ok(()));
    }

    #[test]
    fn owed_idle_entry_wait_ignores_host_work_but_accepts_release_and_shutdown() {
        let worker = WorkerKick::new(Arc::new(ReceiptLog::default()));
        let owed = worker.publish_entry_wait(EntryWaitVenue::OwedIdle);
        worker.wake_from_guest_idle();
        assert_eq!(
            owed.receive.try_recv(),
            Err(mpsc::TryRecvError::Empty),
            "host runnable work cannot wake an occupied physical lease"
        );
        owed.notify.try_send(()).expect("holder release wake");
        assert_eq!(owed.receive.try_recv(), Ok(()));
        worker.interrupt_for_shutdown();
        assert_eq!(owed.receive.try_recv(), Ok(()));
    }

    #[test]
    fn debug_host_wait_census_preserves_ownership_and_exact_work_counts() {
        use carrick_kernel::kernel::debug::KernelDebugAuxProvider;
        for scale in [1, 8, 32] {
            let input = carrick_kernel::kernel::RootBootstrap::for_reference_model(
                13_991,
                carrick_hal::ThreadId::synthetic_for_tests(13_991),
                "host wait debug census".to_owned(),
            )
            .unwrap();
            let (kernel, root) = carrick_kernel::kernel::Kernel::bootstrap_root(input).unwrap();
            root.thread()
                .publish_initial_task_state(super::super::tests::task_state(&root, 42))
                .unwrap();
            let scheduler = Arc::new(Scheduler::new_with_policy(
                kernel,
                Arc::new(carrick_hal::GuestCpuPolicy::new(1)),
            ));
            let registration = scheduler
                .register_executor_bound(
                    Arc::new(crate::vcpu_loop::tests::RuntimeTestExecutorKick::default()),
                    Some(carrick_hal::GuestCpuId::new(0)),
                    false,
                )
                .unwrap();
            scheduler.make_runnable(root.thread().key()).unwrap();
            let running = scheduler.take(&registration).unwrap();
            let provider = HvpatchKernelDebugAuxProvider::new(
                Arc::clone(&scheduler),
                Arc::new(ReceiptLog::default()),
            );
            for count in 1..=scale {
                let token = scheduler.begin_host_wait(&running, &registration).unwrap();
                let rows = serde_json::to_value(provider.scheduler_rows()).unwrap();
                let census = &rows[0]["host_wait"];
                assert_eq!(census["entered"], count);
                assert_eq!(census["resumed"], count - 1);
                assert_eq!(census["slots"][0]["cpu"], 0);
                assert!(census["slots"][0]["owner"].is_null());
                assert_eq!(
                    census["slots"][0]["waiters"][0]["thread"]["tid"],
                    root.thread().key().tid.raw()
                );
                assert_eq!(rows[0]["claimed"], 1, "host wait remains a live claim");
                drop(token);
            }
            let rows = serde_json::to_value(provider.scheduler_rows()).unwrap();
            assert_eq!(rows[0]["host_wait"]["entered"], scale);
            assert_eq!(rows[0]["host_wait"]["resumed"], scale);
            assert_eq!(rows[0]["host_wait"]["slots"], serde_json::json!([]));
            scheduler.settle_exited(running).unwrap();
            scheduler.unregister_executor(&registration).unwrap();
        }
    }
}

/// Which slot in the pool a worker occupies: its startup-channel index and
/// whether it is a spare `M` (no guest CPU, parks until phase 3's `handoffp`)
/// rather than one guest CPU's own executor.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub(crate) struct WorkerSlot {
    pub(crate) index: usize,
    pub(crate) is_spare: bool,
}
