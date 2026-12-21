//! Logical guest thread execution, vCPU state, and runner coordination.
//!
//! Encapsulates thread execution states, scheduler actions, execution leases,
//! crash safe-point participation, CPU accounting, and backend runner gates.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use parking_lot::{Condvar, Mutex};

use carrick_abi::keyring::KeySerial;
use carrick_abi::{LinuxGuestAbi, LinuxSigaltstack, SigSet};
use carrick_el1_abi::{AltStack, BlockedMask, PendingSignals, ThreadControlSlot};
use carrick_fatal::carrick_fatal;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{CpuAffinity, ThreadId};

use crate::kernel::crash_capture::{CrashCaptureGeneration, CrashRegisterVote};
use crate::kernel::ids::{FileTableId, LinuxSignal, LinuxTid, MmId, ThreadSerial};
use crate::kernel::objects::signal::ThreadSignalState;
use crate::kernel::objects::{
    ObjectGraphError, ObjectRevision, SYSTEM_CHARGE_WINDOW, SystemChargeWindow, Task, TaskKey,
    TaskRef, ThreadResources, close_system_charge_window,
};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ThreadKey {
    pub tid: LinuxTid,
    pub serial: ThreadSerial,
}

impl ThreadKey {
    /// The thread an in-guest zone record names (`tid`, `serial` as the host
    /// published them); `None` for a malformed pair.
    /// The exact thread an authenticated entry binding names: EL1 publishes
    /// the switched-in thread's tid as the task key and its serial as the
    /// thread generation (`publish_identity`).
    pub fn from_execution_binding(binding: carrick_core_abi::ExecutionBinding) -> Option<Self> {
        let tid = i32::try_from(binding.task.raw()).ok()?;
        let serial = std::num::NonZeroU64::new(binding.thread_generation.raw())?;
        Self::from_zone_identity(tid, serial)
    }

    pub fn from_zone_identity(tid: i32, serial: std::num::NonZeroU64) -> Option<Self> {
        Some(Self {
            tid: LinuxTid::from_registry_allocation(std::num::NonZeroI32::new(tid)?),
            serial: ThreadSerial::from_registry_allocation(serial),
        })
    }
}

impl std::fmt::Display for ThreadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "thread#{}:{}", self.tid.raw(), self.serial.raw())
    }
}

pub type ThreadRef = Arc<Thread>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunnerDirective {
    Continue,
    Resumed,
    Terminate,
}

#[derive(Debug)]
struct RunnerGateState {
    owner: ThreadKey,
    bound: bool,
    stop_requested: bool,
    parked: bool,
    terminate_requested: bool,
}

#[derive(Debug)]
pub(in crate::kernel) struct RunnerGate {
    state: Mutex<RunnerGateState>,
    changed: Condvar,
}

impl RunnerGate {
    fn new(owner: ThreadKey) -> Self {
        Self {
            state: Mutex::new(RunnerGateState {
                owner,
                bound: false,
                stop_requested: false,
                parked: false,
                terminate_requested: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn bind(
        self: &Arc<Self>,
        key: ThreadKey,
        thread: ThreadRef,
    ) -> Result<ThreadRunner, ObjectGraphError> {
        let mut state = self.state.lock();
        if state.owner != key {
            return Err(ObjectGraphError::RunnerOwnershipChanged(key));
        }
        if state.bound {
            return Err(ObjectGraphError::RunnerAlreadyBound(key));
        }
        if state.stop_requested || state.terminate_requested {
            return Err(ObjectGraphError::RunnerDraining(key));
        }
        state.bound = true;
        Ok(ThreadRunner {
            key,
            gate: Arc::clone(self),
            _thread: thread,
        })
    }

    fn transfer_owner(&self, from: ThreadKey, to: ThreadKey) {
        let mut state = self.state.lock();
        debug_assert_eq!(state.owner, from);
        state.owner = to;
    }

    fn request_stop(&self) {
        let mut state = self.state.lock();
        state.stop_requested = true;
        self.changed.notify_all();
    }

    fn wait_until_parked_or_detached(&self) {
        let mut state = self.state.lock();
        while state.bound && !state.parked {
            self.changed.wait(&mut state);
        }
    }

    fn resume_and_wait(&self) {
        let mut state = self.state.lock();
        state.stop_requested = false;
        self.changed.notify_all();
        while state.bound && state.parked {
            self.changed.wait(&mut state);
        }
    }

    fn terminate_and_wait(&self) {
        let mut state = self.state.lock();
        state.terminate_requested = true;
        state.stop_requested = false;
        self.changed.notify_all();
        while state.bound {
            self.changed.wait(&mut state);
        }
    }
}

#[derive(Debug)]
pub struct ThreadRunner {
    key: ThreadKey,
    gate: Arc<RunnerGate>,
    _thread: ThreadRef,
}

impl ThreadRunner {
    pub const fn key(&self) -> ThreadKey {
        self.key
    }

    pub fn adopt_thread(&mut self, replacement: &ThreadRef) -> Result<(), ObjectGraphError> {
        if !Arc::ptr_eq(&self.gate, &replacement.runner_gate) {
            return Err(ObjectGraphError::RunnerGateMismatch(replacement.key));
        }
        if self.gate.state.lock().owner != replacement.key {
            return Err(ObjectGraphError::RunnerOwnershipChanged(replacement.key));
        }
        self.key = replacement.key;
        self._thread = Arc::clone(replacement);
        Ok(())
    }

    /// Backend runners call this at their operation boundary. A stop request
    /// parks inside this method; only the runner can publish the parked state.
    pub fn checkpoint(&self) -> RunnerDirective {
        let mut state = self.gate.state.lock();
        let resumed = state.stop_requested;
        if resumed {
            state.parked = true;
            self.gate.changed.notify_all();
            while state.stop_requested && !state.terminate_requested {
                self.gate.changed.wait(&mut state);
            }
            state.parked = false;
            self.gate.changed.notify_all();
        }
        if state.terminate_requested {
            RunnerDirective::Terminate
        } else if resumed {
            RunnerDirective::Resumed
        } else {
            RunnerDirective::Continue
        }
    }
}

impl Drop for ThreadRunner {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock();
        state.bound = false;
        state.parked = false;
        self.gate.changed.notify_all();
    }
}

pub(in crate::kernel) struct ExecDrain {
    gates: Vec<Arc<RunnerGate>>,
    resolved: bool,
}

impl ExecDrain {
    pub(in crate::kernel) fn new(gates: Vec<Arc<RunnerGate>>) -> Self {
        for gate in &gates {
            gate.request_stop();
        }
        for gate in &gates {
            gate.wait_until_parked_or_detached();
        }
        Self {
            gates,
            resolved: false,
        }
    }

    pub(in crate::kernel) fn resume_and_wait(mut self) {
        for gate in &self.gates {
            gate.resume_and_wait();
        }
        self.resolved = true;
    }

    pub(in crate::kernel) fn terminate_and_wait(mut self) {
        for gate in &self.gates {
            gate.terminate_and_wait();
        }
        self.resolved = true;
    }
}

impl Drop for ExecDrain {
    fn drop(&mut self) {
        if self.resolved {
            return;
        }
        for gate in &self.gates {
            gate.resume_and_wait();
        }
    }
}

/// Version of one published Kernel-owned task CPU snapshot.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExecutionGeneration(u64);

impl ExecutionGeneration {
    pub const INITIAL: Self = Self(1);

    pub(crate) const fn initial_for_prepared_publication() -> Self {
        Self::INITIAL
    }

    pub(crate) fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Stable identity of a persistent execution slot.
///
/// Production construction arrives with the executor pool in a later task;
/// Task 1 exposes only an explicitly synthetic constructor for state-machine
/// tests, rather than a general raw-ID escape hatch.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExecutorId(u32);

impl ExecutorId {
    pub(in crate::kernel) const fn from_scheduler(raw: u32) -> Self {
        debug_assert!(raw != 0);
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn raw_for_probe(self) -> u32 {
        self.0
    }

    /// Transitional exact owner for the current welded-thread scheduler. Task 4
    /// replaces this with persistent executor-pool IDs; no raw constructor is
    /// exposed.
    pub fn for_transitional_thread(thread: ThreadId) -> Result<Self, ThreadExecutionError> {
        let raw = u32::try_from(thread.raw())
            .map_err(|_| ThreadExecutionError::InvalidTransitionalExecutor(thread))?;
        if raw == 0 {
            return Err(ThreadExecutionError::InvalidTransitionalExecutor(thread));
        }
        Ok(Self(raw))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn synthetic_for_tests(raw: u32) -> Self {
        Self(raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockedReason {
    ChildState,
    HostWait,
}

/// Scheduler-owned task authority. `MmId` is the existing never-reused Kernel
/// identity; no parallel pointer or numeric MM domain is introduced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigratableTaskState {
    pub cpu: GuestCpuState,
    pub mm: MmId,
    pub asid_generation: u64,
}

impl MigratableTaskState {
    fn validate_identity(&self) -> Result<(), ThreadExecutionError> {
        let (cpu_mm_generation, cpu_asid_generation) = self.cpu.task_identity();
        if cpu_mm_generation != self.mm.raw() || cpu_asid_generation != self.asid_generation {
            return Err(ThreadExecutionError::SnapshotCpuIdentityMismatch {
                expected_mm_generation: self.mm.raw(),
                actual_mm_generation: cpu_mm_generation,
                expected_asid_generation: self.asid_generation,
                actual_asid_generation: cpu_asid_generation,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionFailure {
    UnsettledLeaseDropped {
        executor: ExecutorId,
        executor_epoch: u64,
    },
    SnapshotSaveFailed,
    SnapshotRestoreFailed,
    SnapshotGenerationMismatch,
    /// The thread's address space was retired out from under its load: another
    /// thread in the group called `execve`, or the process exited. Linux
    /// terminates every other thread in the group at that point, so this thread
    /// never runs again -- it is a normal end, not a broken executor.
    AddressSpaceRetired,
}

/// Public observation of a thread's scheduler-owned execution state.
///
/// The architectural snapshot is intentionally absent. It remains private in
/// [`ThreadExecutionRecord`] or moves into the exact non-cloneable lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadExecutionState {
    Uninitialized,
    Runnable {
        generation: ExecutionGeneration,
    },
    Running {
        generation: ExecutionGeneration,
        executor: ExecutorId,
        executor_epoch: u64,
        wake_pending: bool,
    },
    SwitchingOut {
        generation: ExecutionGeneration,
        executor: ExecutorId,
        executor_epoch: u64,
        wake_pending: bool,
    },
    Blocked {
        generation: ExecutionGeneration,
        reason: BlockedReason,
        continuation: Option<crate::kernel::continuation::ContinuationId>,
    },
    Exited {
        generation: ExecutionGeneration,
    },
    Failed {
        generation: ExecutionGeneration,
        reason: ExecutionFailure,
    },
}

impl ThreadExecutionState {
    /// Stable probe ordinal for `hvpatch-scheduler-wake` `arg2`.
    pub(crate) const fn probe_kind(self) -> crate::probes::HvpatchThreadExecutionStateKind {
        use crate::probes::HvpatchThreadExecutionStateKind as Kind;
        match self {
            Self::Uninitialized => Kind::Uninitialized,
            Self::Runnable { .. } => Kind::Runnable,
            Self::Running { .. } => Kind::Running,
            Self::SwitchingOut { .. } => Kind::SwitchingOut,
            Self::Blocked { .. } => Kind::Blocked,
            Self::Exited { .. } => Kind::Exited,
            Self::Failed { .. } => Kind::Failed,
        }
    }

    pub const fn generation(self) -> Option<ExecutionGeneration> {
        match self {
            Self::Uninitialized => None,
            Self::Runnable { generation }
            | Self::Running { generation, .. }
            | Self::SwitchingOut { generation, .. }
            | Self::Blocked { generation, .. }
            | Self::Exited { generation }
            | Self::Failed { generation, .. } => Some(generation),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ThreadExecutionError {
    #[error("thread affinity excludes guest CPU {cpu:?}")]
    AffinityExcluded { cpu: carrick_hal::GuestCpuId },
    #[error("thread {0} cannot identify a transitional executor")]
    InvalidTransitionalExecutor(ThreadId),
    #[error("thread execution generation overflowed")]
    GenerationExhausted,
    #[error("scheduler expected thread {expected:?}, got {actual:?}")]
    SchedulerThreadMismatch {
        expected: ThreadKey,
        actual: ThreadKey,
    },
    #[error("a scheduler wake is pending; settlement must publish through the scheduler")]
    SchedulerSettlementRequired,
    #[error("thread execution transition {operation} is invalid from {state:?}")]
    InvalidTransition {
        operation: &'static str,
        state: ThreadExecutionState,
    },
    #[error("execution lease belongs to {actual:?}, not {expected:?}")]
    LeaseOwnerMismatch {
        expected: ThreadKey,
        actual: ThreadKey,
    },
    #[error(
        "execution lease for generation {generation:?}, executor {executor:?}, epoch \
         {executor_epoch} is stale"
    )]
    StaleLease {
        generation: ExecutionGeneration,
        executor: ExecutorId,
        executor_epoch: u64,
    },
    #[error("snapshot architecture mismatch: expected {expected:?}, got {actual:?}")]
    SnapshotArchitectureMismatch {
        expected: LinuxGuestAbi,
        actual: LinuxGuestAbi,
    },
    #[error("snapshot version mismatch: expected {expected}, got {actual}")]
    SnapshotVersionMismatch { expected: u16, actual: u16 },
    #[error("execution lease for generation {generation:?} carries no CPU snapshot")]
    MissingCpuState { generation: ExecutionGeneration },
    #[error("snapshot MM mismatch: expected {expected:?}, got {actual:?}")]
    SnapshotMmMismatch { expected: MmId, actual: MmId },
    #[error("snapshot ASID generation mismatch: expected {expected}, got {actual}")]
    SnapshotAsidGenerationMismatch { expected: u64, actual: u64 },
    #[error(
        "CPU snapshot identity mismatch: expected MM/ASID {expected_mm_generation}/{expected_asid_generation}, got {actual_mm_generation}/{actual_asid_generation}"
    )]
    SnapshotCpuIdentityMismatch {
        expected_mm_generation: u64,
        actual_mm_generation: u64,
        expected_asid_generation: u64,
        actual_asid_generation: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadSchedulerAction {
    Queue {
        key: ThreadKey,
        predecessor: Option<ExecutionGeneration>,
        generation: ExecutionGeneration,
        closing_authorized: bool,
    },
    Kick {
        executor: ExecutorId,
        executor_epoch: u64,
        key: ThreadKey,
        generation: ExecutionGeneration,
    },
    None,
}

impl ThreadSchedulerAction {
    /// The generation a wake queued or kicked, zero when it produced no
    /// scheduler action (`hvpatch-scheduler-wake` `arg4`).
    const fn probe_generation(&self) -> u64 {
        match self {
            Self::Queue { generation, .. } | Self::Kick { generation, .. } => generation.raw(),
            Self::None => 0,
        }
    }
}

#[derive(Debug)]
struct ThreadExecutionRecord {
    state: ThreadExecutionState,
    task_state: Option<Box<MigratableTaskState>>,
    blocked_continuation: Option<Box<crate::kernel::continuation::BlockedContinuation>>,
    leased_continuation: Option<crate::kernel::continuation::ContinuationId>,
    native_record_wait: Option<NativeRecordWait>,
    next_executor_epoch: u64,
    exec_invalidation_pending: bool,
    control_quantum: Option<SchedulerControlQuantum>,
    affinity_residency: Option<AffinityResidency>,
}

/// A native checkpoint still owns the saved CPU frame. Its exact handback
/// (or retirement), rather than a generic wake, releases this dependency.
#[derive(Clone, Copy, Debug)]
struct NativeRecordWait(carrick_el1_abi::RecordRef);

/// A migration nudge belongs to this loaded incarnation, never to an ambient
/// host thread or a recycled executor slot. The weak capability cannot keep
/// an executor alive after its scheduler has retired it.
#[derive(Debug)]
struct AffinityResidency {
    binding: crate::kernel::scheduler::ExecutorBinding,
    kick: Weak<dyn crate::kernel::scheduler::ExecutorKick>,
    token: carrick_core::affinity::AffinityResidencyToken,
}

// The shared authority decides when notification is owed. This adapter only
// retains its exact host transport until the execution lock is released.
#[derive(Default)]
struct HostAffinityNotification(Option<carrick_core::affinity::AffinityNotification>);
impl carrick_core::affinity::AffinityNotifier for HostAffinityNotification {
    fn notify(&mut self, notification: carrick_core::affinity::AffinityNotification) {
        self.0 = Some(notification);
    }
    fn supports_unrouted(&self) -> bool {
        true
    }
}
impl AffinityResidency {
    fn notification(
        &self,
        event: Option<carrick_core::affinity::AffinityNotification>,
    ) -> Option<(
        Arc<dyn crate::kernel::scheduler::ExecutorKick>,
        crate::kernel::scheduler::ExecutorKickToken,
    )> {
        (event?.token == self.token)
            .then(|| self.kick.upgrade())
            .flatten()
            .map(|kick| (kick, self.binding.token()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerControlQuantum {
    pub blocked_reason: Option<BlockedReason>,
    requeue_pending: bool,
}

fn cancel_continuation_slot(
    slot: &mut Option<Box<crate::kernel::continuation::BlockedContinuation>>,
    cause: crate::kernel::continuation::CancellationCause,
) {
    if let Some(continuation) = slot.take() {
        let _ = continuation.cancel(cause);
    }
}

/// Extract typed `(sp, pc)` guest virtual addresses from a parked host CPU
/// snapshot. On AArch64 while blocked in a syscall, `pc` may sit at EL1 while
/// `elr_el1` (or `pending_resume_pc`) retains the EL0 return address.
fn guest_cpu_sp_pc(
    cpu: &GuestCpuState,
    in_syscall: bool,
) -> (carrick_guest_mem::GuestVa, carrick_guest_mem::GuestVa) {
    use carrick_guest_mem::GuestVa;
    match cpu {
        GuestCpuState::X86_64V1(state) => (GuestVa::new(state.rsp()), GuestVa::new(state.rip())),
        GuestCpuState::Aarch64V1(state) => {
            let pc = if in_syscall {
                state
                    .pending_resume_pc
                    .or((state.elr_el1 != 0).then_some(state.elr_el1))
                    .unwrap_or(state.pc)
            } else {
                state.pending_resume_pc.unwrap_or(state.pc)
            };
            (GuestVa::new(state.sp_el0), GuestVa::new(pc))
        }
    }
}

impl ThreadExecutionRecord {
    const fn uninitialized() -> Self {
        Self {
            state: ThreadExecutionState::Uninitialized,
            task_state: None,
            blocked_continuation: None,
            leased_continuation: None,
            native_record_wait: None,
            next_executor_epoch: 1,
            exec_invalidation_pending: false,
            control_quantum: None,
            affinity_residency: None,
        }
    }
}

/// Exact authority to run one thread generation on one executor binding.
///
/// The lease is deliberately non-cloneable. Dropping it before a successful
/// settle operation fails the still-matching thread generation closed.
pub struct ThreadExecutionLease {
    owner: Weak<Thread>,
    owner_key: ThreadKey,
    generation: ExecutionGeneration,
    executor: ExecutorId,
    executor_epoch: u64,
    task_state: Option<Box<MigratableTaskState>>,
    blocked_continuation: Option<Box<crate::kernel::continuation::BlockedContinuation>>,
    settled: bool,
}

/// Typed record proving that an executor binding consumed a live predecessor
/// lease by transitioning it to Exited during `execve`.
///
/// When an operation past the point of no return fails before the successor
/// execution lease can be published, this token proves to the scheduler that
/// the predecessor was legitimately consumed on this binding and should be
/// settled as terminal without failing the claimed execution.
#[derive(Debug, Eq, PartialEq)]
pub struct ExecConsumedPredecessorAuthority {
    thread: ThreadKey,
    generation: ExecutionGeneration,
    executor: ExecutorId,
    executor_epoch: u64,
}

impl ExecConsumedPredecessorAuthority {
    pub const fn thread_key(&self) -> ThreadKey {
        self.thread
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.generation
    }

    pub const fn executor(&self) -> ExecutorId {
        self.executor
    }

    pub const fn executor_epoch(&self) -> u64 {
        self.executor_epoch
    }
}

/// A settlement either consumes the exact lease successfully or returns that
/// same still-live authority with the typed rejection. Callers may retry the
/// returned lease against its true owner; discarding it still invokes the
/// fail-closed unsettled-lease policy.
pub type ThreadExecutionSettlementResult = Result<(), (ThreadExecutionError, ThreadExecutionLease)>;

impl std::fmt::Debug for ThreadExecutionLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ThreadExecutionLease")
            .field("owner_key", &self.owner_key)
            .field("generation", &self.generation)
            .field("executor", &self.executor)
            .field("executor_epoch", &self.executor_epoch)
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

impl ThreadExecutionLease {
    pub const fn thread_key(&self) -> ThreadKey {
        self.owner_key
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.generation
    }

    pub const fn executor(&self) -> ExecutorId {
        self.executor
    }

    pub const fn executor_epoch(&self) -> u64 {
        self.executor_epoch
    }

    pub fn file_table_id(&self) -> Option<FileTableId> {
        self.owner
            .upgrade()
            .map(|thread| thread.resources().files().id())
    }

    /// Bind the exact current residency to its backend slot before entry.
    pub fn attach_affinity_slot(&self, slot: carrick_sched_core::SlotId) -> bool {
        self.owner
            .upgrade()
            .filter(|thread| thread.key() == self.owner_key)
            .is_some_and(|thread| {
                thread.validate_running_execution_lease(self).is_ok()
                    && thread.attach_affinity_slot(slot)
            })
    }

    /// The exact live thread's ABI backing, retained independently of its graph.
    pub fn control_lease(&self) -> Option<super::ThreadControlLease> {
        self.owner
            .upgrade()
            .filter(|thread| thread.key() == self.owner_key)
            .map(|thread| thread.control_lease())
    }

    pub fn visible_tid(&self) -> Option<u32> {
        self.owner
            .upgrade()
            .filter(|thread| thread.key() == self.owner_key)
            .and_then(|thread| crate::namespace::pid::ns_visible_thread_tid(&thread))
    }

    pub fn visible_pid(&self) -> Option<u32> {
        self.owner
            .upgrade()
            .filter(|thread| thread.key() == self.owner_key)
            .and_then(|thread| thread.task())
            .and_then(|task| crate::namespace::pid::ns_visible_task_pid(&task))
    }

    /// Whether the exact leased task is currently owned by a ptrace tracer.
    pub fn ptrace_traced(&self) -> bool {
        self.owner
            .upgrade()
            .filter(|thread| thread.key() == self.owner_key)
            .and_then(|thread| thread.task())
            .is_some_and(|task| task.ptrace_tracer().is_some())
    }

    /// The leased thread's CPU affinity as a mask of guest CPUs 0-63 (0 when
    /// the thread is gone), for the in-guest scheduler's placement.
    pub fn affinity_mask(&self) -> u64 {
        self.owner
            .upgrade()
            .map_or(0, |thread| thread.affinity().words()[0])
    }

    /// Exact address-space authority carried by the architectural snapshot.
    ///
    /// Continuations must derive MM and ASID generations from this non-cloneable
    /// lease, not from a caller-supplied context or from the accidental numeric
    /// equality some backends currently use for their initial ASID.
    pub fn task_state_authority(&self) -> Result<(MmId, u64), ThreadExecutionError> {
        let state = self
            .task_state
            .as_ref()
            .ok_or(ThreadExecutionError::MissingCpuState {
                generation: self.generation,
            })?;
        state.validate_identity()?;
        Ok((state.mm, state.asid_generation))
    }

    /// Return the typed snapshot only when the restoring backend names the
    /// exact architecture and version it implements.
    pub fn task_state_for_restore(
        &self,
        expected_abi: LinuxGuestAbi,
        expected_version: u16,
        expected_mm: MmId,
        expected_asid_generation: u64,
    ) -> Result<&MigratableTaskState, ThreadExecutionError> {
        let Some(state) = self.task_state.as_ref() else {
            return Err(ThreadExecutionError::MissingCpuState {
                generation: self.generation,
            });
        };
        let actual_abi = state.cpu.guest_abi();
        if actual_abi != expected_abi {
            return Err(ThreadExecutionError::SnapshotArchitectureMismatch {
                expected: expected_abi,
                actual: actual_abi,
            });
        }
        let actual_version = state.cpu.version();
        if actual_version != expected_version {
            return Err(ThreadExecutionError::SnapshotVersionMismatch {
                expected: expected_version,
                actual: actual_version,
            });
        }
        if state.mm != expected_mm {
            return Err(ThreadExecutionError::SnapshotMmMismatch {
                expected: expected_mm,
                actual: state.mm,
            });
        }
        if state.asid_generation != expected_asid_generation {
            return Err(ThreadExecutionError::SnapshotAsidGenerationMismatch {
                expected: expected_asid_generation,
                actual: state.asid_generation,
            });
        }
        Ok(state)
    }

    /// Replace the lease's pre-run image with the exact state captured at the
    /// switch-out boundary. Architecture and version may not drift while one
    /// execution generation is running.
    pub fn replace_task_state(
        &mut self,
        replacement: MigratableTaskState,
    ) -> Result<(), ThreadExecutionError> {
        replacement.validate_identity()?;
        let Some(current) = self.task_state.as_ref() else {
            return Err(ThreadExecutionError::MissingCpuState {
                generation: self.generation,
            });
        };
        if current.cpu.guest_abi() != replacement.cpu.guest_abi() {
            return Err(ThreadExecutionError::SnapshotArchitectureMismatch {
                expected: current.cpu.guest_abi(),
                actual: replacement.cpu.guest_abi(),
            });
        }
        if current.cpu.version() != replacement.cpu.version() {
            return Err(ThreadExecutionError::SnapshotVersionMismatch {
                expected: current.cpu.version(),
                actual: replacement.cpu.version(),
            });
        }
        if current.mm != replacement.mm {
            return Err(ThreadExecutionError::SnapshotMmMismatch {
                expected: current.mm,
                actual: replacement.mm,
            });
        }
        if current.asid_generation != replacement.asid_generation {
            return Err(ThreadExecutionError::SnapshotAsidGenerationMismatch {
                expected: current.asid_generation,
                actual: replacement.asid_generation,
            });
        }
        self.task_state = Some(Box::new(replacement));
        Ok(())
    }

    pub fn blocked_continuation(
        &self,
    ) -> Option<&crate::kernel::continuation::BlockedContinuation> {
        self.blocked_continuation.as_deref()
    }

    /// Cancel and remove this lease's blocked continuation during terminal
    /// thread retirement (e.g. `Closing` / `exit_group` waking a host-blocked
    /// or zone-blocked thread via `wake_control` without a `Ready` event).
    /// When `zone_wait_consumed` is `true`, marks any attached `ZoneWait`
    /// consumed so dropping it does not double-cancel a record the runtime
    /// already retired.
    pub fn cancel_blocked_continuation_for_terminal(
        &mut self,
        cause: crate::kernel::continuation::CancellationCause,
        zone_wait_consumed: bool,
    ) -> Option<crate::kernel::continuation::CancellationReceipt> {
        let continuation = self.take_blocked_continuation()?;
        if zone_wait_consumed && let Some(wait) = continuation.zone_wait() {
            wait.mark_consumed();
        }
        Some(continuation.cancel(cause))
    }

    /// Consume a pending `SchedulerControlQuantum` that woke this lease while
    /// its blocked continuation is still `Prepared` or `Enrolled` (awaiting a
    /// future producer event). Returns `Ok(Some(reason))` when the caller
    /// should re-park with `Blocked(reason)` preserving the continuation, or
    /// `Ok(None)` when the continuation is already `Ready`, no longer awaiting
    /// an event (cancelled/dropped: must fail closed), or no control quantum
    /// was active.
    pub fn finish_unready_blocked_control_quantum(
        &mut self,
    ) -> Result<Option<BlockedReason>, ThreadExecutionError> {
        let Some(continuation) = self.blocked_continuation.as_deref() else {
            return Ok(None);
        };
        if continuation.ready_event().is_ok() || !continuation.is_awaiting_event() {
            return Ok(None);
        }
        let thread = self
            .owner
            .upgrade()
            .ok_or(ThreadExecutionError::StaleLease {
                generation: self.generation,
                executor: self.executor,
                executor_epoch: self.executor_epoch,
            })?;
        thread.validate_running_execution_lease(self)?;
        let mut execution = thread.execution.lock();
        let Some(quantum) = execution.control_quantum.take() else {
            return Ok(None);
        };
        drop(execution);
        thread.revision.publish();
        if continuation.ready_event().is_ok() {
            return Ok(None);
        }
        Ok(quantum.blocked_reason)
    }

    pub(crate) fn take_blocked_continuation(
        &mut self,
    ) -> Option<crate::kernel::continuation::BlockedContinuation> {
        let owner = self.owner.upgrade();
        let mut execution = owner.as_ref().map(|owner| owner.execution.lock());
        let continuation = self.blocked_continuation.take()?;
        if let Some(execution) = execution.as_mut()
            && execution.leased_continuation == Some(continuation.id())
        {
            execution.leased_continuation = None;
        }
        Some(*continuation)
    }
}

#[derive(Debug)]
enum ExecutionSettlement {
    Runnable,
    Blocked(BlockedReason),
    BlockedContinuation(
        BlockedReason,
        Box<crate::kernel::continuation::BlockedContinuation>,
    ),
    Exited,
}

impl Drop for ThreadExecutionLease {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Some(owner) = self.owner.upgrade() {
            let _ = owner.fail_unsettled_execution_lease(self);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrashSafePointParticipationId(NonZeroU64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CrashSafePointParticipationError {
    #[error("thread {thread:?} already participates in a crash safe point")]
    AlreadyActive { thread: ThreadKey },
    #[error("thread {thread:?} exhausted crash safe-point participation identities")]
    IdentityExhausted { thread: ThreadKey },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashSafePointRelease {
    Released,
    AlreadyRevoked,
    Superseded,
}

pub struct CrashSafePointParticipation {
    thread: Arc<Thread>,
    id: CrashSafePointParticipationId,
}

impl CrashSafePointParticipation {
    #[cfg(test)]
    fn id_for_test(&self) -> CrashSafePointParticipationId {
        self.id
    }
}

impl Drop for CrashSafePointParticipation {
    fn drop(&mut self) {
        match self.thread.release_crash_safe_point_participation(self.id) {
            CrashSafePointRelease::Released | CrashSafePointRelease::AlreadyRevoked => {}
            CrashSafePointRelease::Superseded => {
                carrick_fatal!(
                    "kernel::crash_safe_point_participation",
                    "crash safe point participation superseded"
                );
            }
        }
    }
}

#[derive(Debug)]
pub struct Thread {
    pub(super) key: ThreadKey,
    registry_id: ThreadId,
    pub(super) task_key: TaskKey,
    task: Weak<Task>,
    resources: ArcSwap<ThreadResources>,
    pub(in crate::kernel) signal_state: Mutex<ThreadSignalState>,
    /// The only storage of this thread's blocked mask, `sigaltstack` and
    /// robust-list head (L2 ABI slot). Allocated with the thread, freed when
    /// the last `Arc<Thread>` drops at reap.
    control: super::ThreadControlLease,
    /// Readiness snapshot of a separate retained CPL0 control at the last
    /// stopped boundary. The native queue and its delivery stay in that slot.
    retained_native_pending_mirror: AtomicU64,
    pub(in crate::kernel) revision: ObjectRevision,
    runner_gate: Arc<RunnerGate>,
    start_gate_open: AtomicBool,
    start_gate_proof_generation: AtomicU64,
    pub(in crate::kernel) child_tid_cleared_in_zone: AtomicBool,
    execution: Mutex<ThreadExecutionRecord>,
    /// Guest USER time charged directly to this exact logical thread across
    /// every host execution interval. Executor slots are never identities.
    cpu_accounting: Arc<ThreadCpuAccounting>,
    /// Guest SYSTEM time for this thread, in nanoseconds: the CPU carrick has
    /// burned servicing THIS thread's syscalls.
    ///
    /// Service time happens on the host thread outside guest execution, and is
    /// measured on that host thread's own `CLOCK_THREAD_CPUTIME_ID`, so a
    /// BLOCKED syscall — `wait4`, `epoll_wait` — contributes nothing, exactly
    /// as on Linux.
    ///
    /// The measurement window is one EXECUTOR RESIDENCY, not one syscall: it
    /// opens at the first dispatch boundary after the executor loads this
    /// thread (`Thread::open_system_charge_window`), closes when the executor
    /// stops running it (`close_system_charge_window`), and is flushed by every
    /// read so the thread's own `getrusage` sees the residency it is inside.
    /// Reading the clock IS a host syscall on Darwin (`thread_selfusage`), so a
    /// per-syscall bracket spent exactly two host syscalls on every guest
    /// syscall of every kind. A residency covers many syscalls and the host
    /// thread runs nothing but this logical thread's service for its whole
    /// length, so the wider window is both cheaper and more complete: it also
    /// charges the trap-decode and vCPU-loop CPU that the per-syscall bracket
    /// excluded and that Linux charges to system time. Guest EXECUTION is IN
    /// the raw window — `hv_vcpu_run` accrues to the host thread's own CPU
    /// clock — and is subtracted from it; see [`SystemChargeWindow`].
    /// This thread's answer to one task-local crash-capture generation: exact
    /// architectural state read at a safe point, or an explicit withdrawal
    /// from a park it cannot publish from. The generation prevents a delayed
    /// sibling from contaminating a later capture attempt.
    crash_vote: Mutex<Option<(CrashCaptureGeneration, CrashRegisterVote)>>,
    /// Exact architectural registers stashed when this thread parks / blocks /
    /// suspends. Collected for core publication if a sibling crashes while
    /// this thread is not on an active vCPU lease.
    parked_registers: Mutex<Option<carrick_hal::Aarch64CoreRegisters>>,
    /// Non-zero generation owned by the exact live executor quantum that can
    /// still reach a crash safe point. Retirement may revoke it to zero; a
    /// stale guard may never clear a successor's different generation.
    crash_safe_point_participant: AtomicU64,
    /// Next never-reused crash-safe-point participation generation.
    next_crash_safe_point_participation: AtomicU64,
    /// `KEY_SPEC_THREAD_KEYRING`, materialised on demand.
    ///
    /// Per-THREAD, keyed by this object's exact [`ThreadKey`] rather than by a
    /// host tid: under HVPatch a guest thread is a host pthread of one carrier,
    /// so a tid-keyed table would alias across guest processes and would go
    /// stale the moment a tid was reused. `keyrings(7)` makes this the one
    /// keyring a `fork` child does NOT inherit, which every constructor here
    /// gets for free by starting it at `None`.
    thread_keyring: Mutex<Option<KeySerial>>,
    last_cpu: AtomicU32,
}

#[derive(Debug, Default)]
struct ThreadCpuAccounting {
    user_ns: AtomicU64,
    system_ns: AtomicU64,
    /// `guest_run_clock_ns()` at which this thread entered guest execution, or
    /// 0 while it is not executing guest code. A vCPU commits its run into
    /// `user_ns` only when it traps back to the runtime, and a guest that
    /// spins never traps — so a reader that must see the CPU the guest is
    /// burning RIGHT NOW (the `RLIMIT_CPU` watchdog, a CPU itimer) adds the
    /// open interval instead of waiting for a trap that will not come.
    active_since_ns: AtomicU64,
}
/// One thread's guest user CPU at an instant: see
/// [`Thread::sample_cpu_including_active`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadCpuSample {
    /// Committed user CPU plus the open guest run, if any.
    pub cpu_ns: u64,
    /// Whether the thread is inside a guest run right now.
    pub running_guest: bool,
}

/// One task's guest user CPU at an instant: see
/// [`Task::sample_cpu_including_active`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskCpuSample {
    /// Every live thread's [`ThreadCpuSample::cpu_ns`] plus exited threads'.
    pub cpu_ns: u64,
    /// How many threads are inside a guest run right now — the number of
    /// host CPUs this figure can be growing on.
    pub running_guest_threads: u64,
}

/// Monotonic host clock for the open guest-run interval, in nanoseconds.
/// Only differences between two readings are ever used; the time source is
/// the host's to own, so this holds no state of its own.
fn guest_run_clock_ns() -> u64 {
    carrick_host::clock::host_clock_uptime_ns()
}

#[derive(Debug)]
pub struct OpenedStartGate {
    thread: ThreadKey,
    generation: ExecutionGeneration,
}

impl OpenedStartGate {
    pub const fn thread(&self) -> ThreadKey {
        self.thread
    }

    pub const fn generation(&self) -> ExecutionGeneration {
        self.generation
    }
}

#[cfg(test)]
std::thread_local! {
    static PREPARE_ZONE_HANDBACK_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl Thread {
    /// Durable receipt copied from this exact birth entry's ExitedInZone
    /// transition before the reusable ABI entry is reaped.
    pub fn child_tid_cleared_in_zone(&self) -> bool {
        self.child_tid_cleared_in_zone.load(Ordering::Acquire)
    }

    pub fn last_cpu(&self) -> Option<carrick_hal::GuestCpuId> {
        let raw = self.last_cpu.load(Ordering::Relaxed);
        if raw == u32::MAX {
            None
        } else {
            Some(carrick_hal::GuestCpuId::new(raw))
        }
    }

    pub fn last_cpu_raw(&self) -> u32 {
        self.last_cpu.load(Ordering::Relaxed)
    }

    pub fn set_last_cpu(&self, cpu: carrick_hal::GuestCpuId) {
        self.last_cpu.store(cpu.as_u32(), Ordering::Relaxed);
    }

    /// The guest CPUs this thread may be placed on. `Copy`, so the placement
    /// path reads it without allocating.
    pub fn affinity(&self) -> carrick_hal::CpuAffinity {
        carrick_hal::CpuAffinity::from_words(self.control.affinity().words())
    }

    /// Scheduling permission belongs to the exact target thread's current
    /// resource generation, not the thread group's leader projection.
    pub(crate) fn scheduling_credentials(&self) -> Arc<super::Credentials> {
        self.resources().credentials()
    }

    pub fn set_affinity(&self, affinity: carrick_hal::CpuAffinity) {
        let notification = {
            let execution = self.execution.lock();
            let mut notifier = HostAffinityNotification::default();
            self.control.change_affinity(
                carrick_core::affinity::CpuAffinity::from_words(affinity.words()),
                &mut notifier,
            );
            execution
                .affinity_residency
                .as_ref()
                .and_then(|r| r.notification(notifier.0))
        };
        if let Some((kick, token)) = notification {
            kick.deliver_exact(token);
        }
    }

    pub(in crate::kernel) fn publish_affinity_residency(
        &self,
        binding: crate::kernel::scheduler::ExecutorBinding,
        cpu: carrick_hal::GuestCpuId,
        kick: Weak<dyn crate::kernel::scheduler::ExecutorKick>,
    ) -> Result<(), ThreadExecutionError> {
        let notification = {
            let mut execution = self.execution.lock();
            if !matches!(execution.state, ThreadExecutionState::Running {
                generation, executor, executor_epoch, ..
            } if generation == binding.generation() && executor == binding.executor()
                && executor_epoch == binding.executor_epoch())
            {
                return Err(ThreadExecutionError::InvalidTransition {
                    operation: "publish_affinity_residency",
                    state: execution.state,
                });
            }
            self.retire_affinity_residency(&mut execution);
            let mut notifier = HostAffinityNotification::default();
            let token = self
                .control
                .affinity_authority()
                .bind(cpu.as_u32(), &mut notifier)
                .map_err(|_| ThreadExecutionError::GenerationExhausted)?;
            let residency = AffinityResidency {
                binding,
                kick,
                token,
            };
            let notification = residency.notification(notifier.0);
            execution.affinity_residency = Some(residency);
            notification
        };
        if let Some((kick, token)) = notification {
            kick.deliver_exact(token);
        }
        Ok(())
    }

    /// Attach only the currently claimed host residency before guest entry.
    pub fn attach_affinity_slot(&self, slot: carrick_sched_core::SlotId) -> bool {
        let (attached, notification) = {
            let execution = self.execution.lock();
            let Some(residency) = execution.affinity_residency.as_ref() else {
                return false;
            };
            let mut notifier = HostAffinityNotification::default();
            let attached =
                self.control
                    .affinity_authority()
                    .attach(residency.token, slot, &mut notifier);
            (attached, residency.notification(notifier.0))
        };
        if let Some((kick, token)) = notification {
            kick.deliver_exact(token);
        }
        attached
    }

    fn retire_affinity_residency(&self, execution: &mut ThreadExecutionRecord) {
        if let Some(residency) = execution.affinity_residency.take() {
            self.control.affinity_authority().unbind(residency.token);
        }
    }

    pub(in crate::kernel) fn open_start_gate(&self) {
        self.start_gate_open.store(true, Ordering::Release);
    }

    pub fn take_opened_start_gate(
        &self,
        generation: ExecutionGeneration,
    ) -> Option<OpenedStartGate> {
        let execution = self.execution.lock();
        if !self.start_gate_open.load(Ordering::Acquire)
            || execution.state.generation() != Some(generation)
            || self
                .start_gate_proof_generation
                .compare_exchange(0, generation.raw(), Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return None;
        }
        Some(OpenedStartGate {
            thread: self.key,
            generation,
        })
    }

    pub(crate) fn parked_task_state_authority(
        &self,
        generation: ExecutionGeneration,
    ) -> Option<(MmId, u64)> {
        let execution = self.execution.lock();
        (execution.state.generation() == Some(generation))
            .then(|| execution.task_state.as_ref())
            .flatten()
            .map(|state| (state.mm, state.asid_generation))
    }

    /// Authenticate one exact live execution lease before exposing the MM
    /// identity carried by its architectural task snapshot.
    pub(crate) fn authenticate_task_state_authority(
        &self,
        lease: &ThreadExecutionLease,
    ) -> Result<(MmId, u64), ThreadExecutionError> {
        self.validate_execution_lease_owner(lease)?;
        let execution = self.execution.lock();
        if !Self::execution_state_matches_lease(execution.state, lease) {
            return Err(Self::stale_lease_error(lease));
        }
        drop(execution);
        lease.task_state_authority()
    }

    pub const fn key(&self) -> ThreadKey {
        self.key
    }

    /// Diagnostic rendering for the debug snapshot: the execution state plus
    /// the two slot-presence facts a scheduler-freeze diagnosis needs (a
    /// Runnable thread without task_state is UNCLAIMABLE — claim_runnable
    /// fails `claim_runnable_without_cpu_state` and the queue row is shredded).
    pub fn execution_diagnostic(&self) -> String {
        Self::format_execution(&self.execution.lock())
    }

    /// [`Self::execution_diagnostic`] without waiting past `deadline`: the
    /// degraded kernel snapshot of a wedged carrier must not block on a
    /// thread whose execution record a stuck executor holds.
    pub(in crate::kernel) fn execution_diagnostic_until(
        &self,
        deadline: std::time::Instant,
    ) -> Option<String> {
        self.execution
            .try_lock_until(deadline)
            .map(|execution| Self::format_execution(&execution))
    }

    /// Independent atomic observations, not an additional coherent graph row.
    pub(in crate::kernel) fn lifecycle_diagnostic(&self) -> String {
        let page = self.control.lifecycle();
        let census = carrick_core::lifecycle::census(&*page);
        let mut line = ::std::format!(
            "lifecycle gate={:?} live={} claimed={} exit_wait={:?} control_entry={:?} host_retirement={:?}",
            census.gate,
            census.live,
            census.claimed,
            page.exit_wait(),
            self.control.entry(),
            self.control.host_retirement(),
        );
        // A published exit channel names a Closing owner: report what its
        // readiness check sees. The pin table gets one bounded attempt.
        if page.exit_wait().is_some() {
            line.push(' ');
            line.push_str(&Self::closing_readiness_diagnostic(&self.control));
        }
        line
    }

    /// The Closing readiness census of `control`'s process page.
    pub(in crate::kernel) fn closing_readiness_diagnostic(
        control: &super::ThreadControlLease,
    ) -> String {
        let page = control.lifecycle();
        let view = match control.birth_controls_observed() {
            Some(pins) => {
                let pool: Vec<_> = pins
                    .iter()
                    .map(|(entry, control)| (*entry, &**control))
                    .collect();
                page.closing_readiness(&pool).to_string()
            }
            None => ::std::format!(
                "{} (pool controls unavailable: pin table busy)",
                page.closing_readiness(&[])
            ),
        };
        // The page view beside the owner's own last not-ready verdict.
        ::std::format!("{view} {}", page.closing_verdict())
    }

    fn format_execution(execution: &ThreadExecutionRecord) -> String {
        format!(
            "{:?} task_state={} continuation={} control_quantum={:?}",
            execution.state,
            execution.task_state.is_some(),
            execution.blocked_continuation.is_some(),
            execution.control_quantum
        )
    }

    /// What the parked continuation on this thread is actually waiting on.
    ///
    /// `execution_diagnostic` reports only that a continuation is present.
    /// A lost wake needs the next question answered — which family, which
    /// probe, and whether the wait service still holds a registration a
    /// producer can publish into — and a watchdog wedge snapshot is normally
    /// the only evidence available. See
    /// [`BlockedContinuation::diagnostic`](crate::kernel::continuation::BlockedContinuation::diagnostic).
    #[cfg(test)]
    pub(crate) fn blocked_ready_event_for_test(
        &self,
    ) -> Result<
        crate::kernel::continuation::ContinuationEvent,
        crate::kernel::continuation::ContinuationResumeError,
    > {
        self.execution
            .lock()
            .blocked_continuation
            .as_ref()
            .ok_or(crate::kernel::continuation::ContinuationResumeError::MissingContinuation)?
            .ready_event()
    }

    pub fn continuation_diagnostic(
        &self,
    ) -> Option<crate::kernel::continuation::ContinuationDiagnostic> {
        let execution = self.execution.lock();
        let diagnostic = execution
            .blocked_continuation
            .as_ref()
            .map(|c| c.diagnostic());
        drop(execution);
        diagnostic
    }

    pub fn execution_state(&self) -> ThreadExecutionState {
        self.execution.lock().state
    }

    pub fn exec_invalidation_pending(&self) -> bool {
        self.execution.lock().exec_invalidation_pending
    }

    /// Hold this exact execution generation stable while a scheduler commits
    /// dependent authority. The callback may acquire run-queue state; callers
    /// must never call it from a queue-held path.
    /// Diagnostic rendering of the execution state (variant name and its
    /// generation) for the generation-observer abort path.
    pub(crate) fn execution_state_diagnostic(&self) -> String {
        let execution = self.execution.lock();
        format!("{:?}", execution.state)
    }

    pub(crate) fn with_active_execution_generation<R>(
        &self,
        generation: ExecutionGeneration,
        commit: impl FnOnce() -> R,
    ) -> Option<R> {
        let execution = self.execution.lock();
        matches!(
            execution.state,
            ThreadExecutionState::Runnable {
                generation: active
            } | ThreadExecutionState::Running {
                generation: active,
                ..
            } | ThreadExecutionState::SwitchingOut {
                generation: active,
                ..
            } | ThreadExecutionState::Blocked {
                generation: active,
                ..
            } if active == generation
        )
        .then(commit)
    }

    /// Minimal Linux run-state projection consumed by `/proc` wiring in a
    /// later task. Executor identity is deliberately absent from the answer.
    pub const fn linux_run_state_from_execution(state: ThreadExecutionState) -> Option<char> {
        match state {
            ThreadExecutionState::Runnable { .. } | ThreadExecutionState::Running { .. } => {
                Some('R')
            }
            ThreadExecutionState::Blocked { .. } => Some('S'),
            ThreadExecutionState::Uninitialized
            | ThreadExecutionState::SwitchingOut { .. }
            | ThreadExecutionState::Exited { .. }
            | ThreadExecutionState::Failed { .. } => None,
        }
    }

    /// The thread's Linux run state. A zone thread's execution state is the
    /// host's last word on it, but where the guest schedules, EL1 moves it
    /// without the host: a thread may be parked on a home or foreign EL1
    /// record while its vCPU idles, and a thread in a host zone
    /// wait may be queued or running in EL1. The zone's claim word is the
    /// authority for those, so it decides `S` or `R` there.
    pub fn linux_run_state(&self) -> Option<char> {
        let execution = self.execution.lock();
        let base = Self::linux_run_state_from_execution(execution.state);
        let zone = match execution.state {
            ThreadExecutionState::Blocked { .. } => execution
                .native_record_wait
                .and_then(|wait| crate::el1_zone::record_runs(wait.0))
                .or_else(|| {
                    execution
                        .blocked_continuation
                        .as_ref()
                        .and_then(|continuation| continuation.zone_wait())
                        .and_then(|wait| crate::el1_zone::record_runs(wait.record))
                })
                .map(|runs| if runs { 'R' } else { 'S' }),
            ThreadExecutionState::Uninitialized
            | ThreadExecutionState::Running { .. }
            | ThreadExecutionState::Runnable { .. }
            | ThreadExecutionState::SwitchingOut { .. } => self
                .control_slot()
                .zone_record()
                .and_then(|record| crate::el1_zone::thread_record_runs(record, self.key))
                .map(|runs| if runs { 'R' } else { 'S' }),
            _ => None,
        };
        zone.or(base)
    }

    /// Authoritative `/proc/<pid>/task/<tid>/syscall` observation for this
    /// thread, keyed on `self.key` (tid + serial) and `RecordRef` incarnation.
    /// Copies state out from under `self.execution` before probing any zone
    /// wait queue so no execution lock is held across zone locking.
    pub fn proc_syscall(
        &self,
        kernel: &crate::kernel::Kernel,
        task: &Task,
    ) -> Option<carrick_vfs::SyntheticProcSyscall> {
        use carrick_abi::NativeNr;
        use carrick_guest_mem::GuestVa;
        use carrick_sched_core::ZoneSyscallObservation;
        use carrick_vfs::SyntheticProcSyscall;

        let (exec_state, cont_syscall, zone_record, cpu_sp_pc) = {
            let execution = self.execution.lock();
            let in_syscall = matches!(execution.state, ThreadExecutionState::Blocked { .. });
            let cont_syscall = execution
                .blocked_continuation
                .as_ref()
                .and_then(|continuation| continuation.syscall_request());
            let zone_record = execution
                .native_record_wait
                .map(|wait| wait.0)
                .or_else(|| {
                    execution
                        .blocked_continuation
                        .as_ref()
                        .and_then(|continuation| continuation.zone_wait())
                        .map(|wait| wait.record)
                })
                .or_else(|| self.control_slot().zone_record());
            let cpu_sp_pc = execution
                .task_state
                .as_ref()
                .map(|state| guest_cpu_sp_pc(&state.cpu, in_syscall));
            (execution.state, cont_syscall, zone_record, cpu_sp_pc)
        };

        if matches!(
            exec_state,
            ThreadExecutionState::Exited { .. } | ThreadExecutionState::Failed { .. }
        ) {
            return None;
        }

        if let Some(record) = zone_record {
            match crate::el1_zone::thread_syscall_by_record(kernel, record, self.key) {
                ZoneSyscallObservation::Parked(regs) => {
                    return Some(SyntheticProcSyscall::Blocked {
                        number: NativeNr(regs.number),
                        args: regs.args,
                        sp: GuestVa::new(regs.sp),
                        pc: GuestVa::new(regs.pc),
                    });
                }
                ZoneSyscallObservation::Running => return Some(SyntheticProcSyscall::Running),
                ZoneSyscallObservation::ParkedUnavailable
                | ZoneSyscallObservation::HostOwned { .. }
                | ZoneSyscallObservation::NotFound => {}
            }
        }

        if matches!(exec_state, ThreadExecutionState::Blocked { .. })
            && let Some(request) = cont_syscall
        {
            let sp = request
                .current_guest_sp
                .map(GuestVa::new)
                .or_else(|| cpu_sp_pc.map(|(sp, _)| sp))
                .unwrap_or(GuestVa::new(0));
            let pc = cpu_sp_pc.map(|(_, pc)| pc).unwrap_or(GuestVa::new(0));
            return Some(SyntheticProcSyscall::Blocked {
                number: request.native_number,
                args: request.args.0,
                sp,
                pc,
            });
        }

        let (sp, pc) = cpu_sp_pc.unwrap_or((GuestVa::new(0), GuestVa::new(0)));
        if task.is_job_control_stopped()
            || matches!(exec_state, ThreadExecutionState::Blocked { .. })
        {
            return Some(SyntheticProcSyscall::NotInSyscall { sp, pc });
        }

        Some(SyntheticProcSyscall::Running)
    }

    /// Decide one exact scheduler wake while holding only this thread's
    /// execution record. Queue insertion and kick delivery are returned as
    /// typed actions and must happen after this method releases the lock.
    pub(crate) fn scheduler_wake(
        &self,
        expected: ThreadKey,
    ) -> Result<ThreadSchedulerAction, ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        let mut execution = self.execution.lock();
        let found = execution.state;
        let action = self.decide_scheduler_wake_action(&mut execution)?;
        drop(execution);
        self.revision.publish();
        crate::probes::hvpatch_scheduler_wake(
            self.key.serial.raw(),
            crate::probes::HvpatchSchedulerWakeKind::Wake,
            found.probe_kind(),
            found.generation().map_or(0, ExecutionGeneration::raw),
            action.probe_generation(),
        );
        Ok(action)
    }

    /// Decide one exact scheduler wake targeting a specific execution generation.
    ///
    /// A registered continuation may remain owned after control quanta move
    /// the thread beyond the registration's original generation. A retired
    /// continuation or generation returns `None` as a benign wake no-op.
    pub(crate) fn scheduler_wake_exact(
        &self,
        expected: ThreadKey,
        target_generation: ExecutionGeneration,
        continuation: Option<crate::kernel::continuation::ContinuationId>,
    ) -> Result<ThreadSchedulerAction, ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        let mut execution = self.execution.lock();
        let found = execution.state;
        // A registration remains the same producer authority while control
        // quanta advance the scheduler generation. A claimed lease moves the
        // continuation out of this record, retaining its ID separately.
        let owns_continuation = continuation.is_some_and(|id| {
            execution
                .blocked_continuation
                .as_ref()
                .is_some_and(|owned| owned.id() == id)
                || execution.leased_continuation == Some(id)
        });
        let is_stale = match execution.state {
            ThreadExecutionState::Uninitialized
            | ThreadExecutionState::Exited { .. }
            | ThreadExecutionState::Failed { .. } => true,
            ThreadExecutionState::Blocked { generation, .. }
            | ThreadExecutionState::Runnable { generation }
            | ThreadExecutionState::Running { generation, .. }
            | ThreadExecutionState::SwitchingOut { generation, .. } => {
                !owns_continuation
                    && generation != target_generation
                    && target_generation.next() != Some(generation)
            }
        };

        if is_stale {
            return Ok(ThreadSchedulerAction::None);
        }

        let action = self.decide_scheduler_wake_action(&mut execution)?;
        drop(execution);
        self.revision.publish();
        crate::probes::hvpatch_scheduler_wake(
            self.key.serial.raw(),
            crate::probes::HvpatchSchedulerWakeKind::Wake,
            found.probe_kind(),
            found.generation().map_or(0, ExecutionGeneration::raw),
            action.probe_generation(),
        );
        Ok(action)
    }

    /// Authenticate a cancellation control wake without treating an
    /// unreleased wait source as Ready.
    pub(crate) fn owns_cancelled_continuation(
        &self,
        id: crate::kernel::continuation::ContinuationId,
        source_generation: ExecutionGeneration,
    ) -> bool {
        let execution = self.execution.lock();
        let live_generation = match execution.state {
            ThreadExecutionState::Blocked { generation, .. }
            | ThreadExecutionState::Runnable { generation }
            | ThreadExecutionState::Running { generation, .. }
            | ThreadExecutionState::SwitchingOut { generation, .. } => generation,
            ThreadExecutionState::Uninitialized
            | ThreadExecutionState::Exited { .. }
            | ThreadExecutionState::Failed { .. } => return false,
        };
        live_generation.raw() >= source_generation.raw()
            && (execution
                .blocked_continuation
                .as_ref()
                .is_some_and(|owned| owned.id() == id)
                || execution.leased_continuation == Some(id))
    }

    /// The native fault service retains execution even before its host zone
    /// continuation is enrolled. Generic/control wakes cannot replace it.
    fn native_exception_record(&self) -> Option<carrick_el1_abi::RecordRef> {
        let (zone, record) = crate::el1_zone::zone()
            .or_else(carrick_el1_abi::zone_tables)
            .zip(self.control_slot().zone_record())?;
        carrick_core::terminal::native_exception_retains_terminal_wake(
            zone,
            record,
            self.control_slot(),
            carrick_core_abi::EntryTaskKey::from_raw(
                carrick_el1_abi::El1TaskId::from_linux_tid(self.key.tid.raw()).raw(),
            ),
            carrick_core_abi::EntryThreadGeneration::from_raw(self.key.serial.raw()),
        )
        .then_some(record)
    }

    fn native_execution_pending(&self, execution: &mut ThreadExecutionRecord) -> bool {
        if execution.native_record_wait.is_none() {
            execution.native_record_wait = self.native_exception_record().map(NativeRecordWait);
        }
        let Some(NativeRecordWait(record)) = execution.native_record_wait else {
            return false;
        };
        let Some(zone) = crate::el1_zone::zone().or_else(carrick_el1_abi::zone_tables) else {
            return true;
        };
        // Recheck the authenticated snapshot, including a checkpoint that
        // completed/retired between authentication and installing this wait.
        if zone.host_resume_readiness(record) == Some(false) {
            return true;
        }
        execution.native_record_wait = None;
        false
    }

    fn claim_native_control(&self, execution: &mut ThreadExecutionRecord) {
        if let Some(NativeRecordWait(record)) = execution.native_record_wait {
            // An exception operation stays with its service. Once its native
            // checkpoint has completed, ordinary control may claim the saved
            // user frame (or kick its running slot), as for a zone wait.
            let _ = crate::el1_zone::claim(record, None, carrick_el1_abi::Handback::Control);
        }
    }

    fn decide_scheduler_wake_action(
        &self,
        execution: &mut ThreadExecutionRecord,
    ) -> Result<ThreadSchedulerAction, ThreadExecutionError> {
        if matches!(execution.state, ThreadExecutionState::Blocked { .. })
            && self.native_execution_pending(execution)
        {
            return Ok(ThreadSchedulerAction::None);
        }
        match execution.state {
            ThreadExecutionState::Blocked {
                generation: predecessor,
                ..
            } => {
                if execution
                    .blocked_continuation
                    .as_ref()
                    .is_some_and(|continuation| !continuation.accepts_scheduler_wake_now())
                {
                    Ok(ThreadSchedulerAction::None)
                } else {
                    let generation = predecessor
                        .next()
                        .ok_or(ThreadExecutionError::GenerationExhausted)?;
                    if let Some(continuation) = execution.blocked_continuation.as_ref()
                        && continuation.scheduler_ready().is_none()
                    {
                        return Ok(ThreadSchedulerAction::None);
                    }
                    self.retire_affinity_residency(execution);
                    execution.state = ThreadExecutionState::Runnable { generation };
                    Ok(ThreadSchedulerAction::Queue {
                        key: self.key,
                        predecessor: Some(predecessor),
                        generation,
                        closing_authorized: true,
                    })
                }
            }
            ThreadExecutionState::Runnable { generation } => {
                if let Some(continuation) = execution.blocked_continuation.as_ref() {
                    if execution.control_quantum.is_some() {
                        if continuation.accepts_scheduler_wake_now() {
                            continuation.publish_ready_event(
                                crate::kernel::continuation::ContinuationEvent::Ready,
                            );
                        }
                        if continuation.enrolment_pending() {
                            return Ok(ThreadSchedulerAction::None);
                        }
                    } else if continuation.enrolled_ready().is_err() {
                        return Ok(ThreadSchedulerAction::None);
                    }
                }
                Ok(ThreadSchedulerAction::Queue {
                    key: self.key,
                    predecessor: None,
                    generation,
                    closing_authorized: false,
                })
            }
            ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch,
                ..
            } => {
                execution.state = ThreadExecutionState::Running {
                    generation,
                    executor,
                    executor_epoch,
                    wake_pending: true,
                };
                Ok(ThreadSchedulerAction::Kick {
                    executor,
                    executor_epoch,
                    key: self.key,
                    generation,
                })
            }
            ThreadExecutionState::SwitchingOut {
                generation,
                executor,
                executor_epoch,
                ..
            } => {
                self.retire_affinity_residency(execution);
                execution.state = ThreadExecutionState::SwitchingOut {
                    generation,
                    executor,
                    executor_epoch,
                    wake_pending: true,
                };
                Ok(ThreadSchedulerAction::None)
            }
            state => Err(ThreadExecutionError::InvalidTransition {
                operation: "scheduler_wake",
                state,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare_zone_handback_calls() -> usize {
        PREPARE_ZONE_HANDBACK_CALLS.with(core::cell::Cell::get)
    }

    /// The host owns `record` now (a wake, or the executor of the vCPU slot
    /// that ran it handing it back): if this thread's blocked continuation is
    /// the zone wait on `record`, make it ready. A thread still settling (its
    /// continuation not yet registered) sees the host-owned record when it
    /// enrolls. Capture the exact wake target under the same execution lock;
    /// a registered different wait or an inactive thread owes no zone wake.
    pub(crate) fn prepare_zone_handback(
        &self,
        record: carrick_el1_abi::RecordRef,
    ) -> Option<crate::kernel::scheduler::ExactWakeTarget> {
        #[cfg(test)]
        PREPARE_ZONE_HANDBACK_CALLS.with(|calls| calls.set(calls.get() + 1));
        if carrick_el1_abi::zone_tables()
            .is_some_and(|zone| zone.host_resume_readiness(record) == Some(false))
        {
            return None;
        }
        let execution = self.execution.lock();
        let generation = execution.state.generation()?;
        let mut target =
            crate::kernel::scheduler::ExactWakeTarget::new(self.task_key(), self.key, generation);
        if let Some(continuation) = execution.blocked_continuation.as_ref() {
            if continuation
                .zone_wait()
                .is_none_or(|wait| wait.record != record)
            {
                return None;
            }
            continuation.publish_ready_event(crate::kernel::continuation::ContinuationEvent::Ready);
            // Control quanta can advance the generation while this exact
            // continuation stays owned. Capture both under the same lock.
            target = target.for_continuation(continuation.id());
        } else if !matches!(
            execution.state,
            ThreadExecutionState::Running { .. } | ThreadExecutionState::SwitchingOut { .. }
        ) && execution
            .native_record_wait
            .is_none_or(|wait| wait.0 != record)
        {
            return None;
        }
        Some(target)
    }

    /// Schedule owner-thread control work without manufacturing readiness for
    /// the guest continuation. A real producer wake may still arrive while the
    /// control quantum runs; that independent edge uses `wake_pending` and
    /// publishes `ContinuationEvent::Ready` during settlement as usual.
    pub(crate) fn scheduler_control_wake(
        &self,
        expected: ThreadKey,
    ) -> Result<ThreadSchedulerAction, ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        let mut execution = self.execution.lock();
        let found = execution.state;
        if matches!(found, ThreadExecutionState::Blocked { .. })
            && self.native_execution_pending(&mut execution)
        {
            self.claim_native_control(&mut execution);
            if self.native_execution_pending(&mut execution) {
                return Ok(ThreadSchedulerAction::None);
            }
        }
        // A thread parked in the in-guest zone runs only once the host owns
        // its record. If EL1 holds it (it is running, or woken, on a vCPU
        // slot), the claim kicked that slot, whose executor hands it back at
        // the exit and makes it runnable; there is nothing to queue here.
        // Otherwise the host now owns it and it is woken like any handback:
        // its wait ends (spuriously, as far as the guest can tell), which
        // needs no control quantum and leaves nothing to restore.
        if let ThreadExecutionState::Blocked {
            generation: predecessor,
            ..
        } = execution.state
            && let Some(wait) = execution
                .blocked_continuation
                .as_ref()
                .and_then(|continuation| continuation.zone_wait())
        {
            match crate::el1_zone::claim(wait.record, None, carrick_el1_abi::Handback::Control) {
                carrick_el1_abi::HostClaim::Deferred
                | carrick_el1_abi::HostClaim::El1Held { .. } => {
                    return Ok(ThreadSchedulerAction::None);
                }
                carrick_el1_abi::HostClaim::Claimed
                | carrick_el1_abi::HostClaim::AlreadyHost
                | carrick_el1_abi::HostClaim::Stale => {
                    let generation = predecessor
                        .next()
                        .ok_or(ThreadExecutionError::GenerationExhausted)?;
                    if let Some(continuation) = execution.blocked_continuation.as_ref()
                        && continuation.scheduler_ready().is_none()
                    {
                        return Ok(ThreadSchedulerAction::None);
                    }
                    self.retire_affinity_residency(&mut execution);
                    execution.state = ThreadExecutionState::Runnable { generation };
                    drop(execution);
                    self.revision.publish();
                    return Ok(ThreadSchedulerAction::Queue {
                        key: self.key,
                        predecessor: Some(predecessor),
                        generation,
                        closing_authorized: true,
                    });
                }
            }
        }
        // A retry may temporarily park the same quantum as HostWait. Preserve
        // a blocked reason only when there is an actual continuation token to
        // displace and later restore. Fork/clone/job-control retry phases also
        // park as Blocked, but own their state in the production phase rather
        // than in `blocked_continuation`; treating their reason as restorable
        // would manufacture an impossible deferred-continuation obligation.
        if execution.control_quantum.is_none() {
            let blocked_reason = match (execution.state, execution.blocked_continuation.is_some()) {
                (ThreadExecutionState::Blocked { reason, .. }, true) => Some(reason),
                _ => None,
            };
            execution.control_quantum = Some(SchedulerControlQuantum {
                blocked_reason,
                requeue_pending: matches!(
                    execution.state,
                    ThreadExecutionState::Running { .. }
                        | ThreadExecutionState::SwitchingOut { .. }
                ),
            });
        } else if matches!(
            execution.state,
            ThreadExecutionState::Running { .. } | ThreadExecutionState::SwitchingOut { .. }
        ) && let Some(quantum) = execution.control_quantum.as_mut()
        {
            quantum.requeue_pending = true;
        }
        // A control-only wake has no Ready event to replay. Leave its
        // quantum latched for the exact settlement to pick up at enrolment.
        if execution
            .blocked_continuation
            .as_ref()
            .is_some_and(|c| c.enrolment_pending())
        {
            return Ok(ThreadSchedulerAction::None);
        }
        let action = match execution.state {
            ThreadExecutionState::Blocked {
                generation: predecessor,
                ..
            } => {
                let generation = predecessor
                    .next()
                    .ok_or(ThreadExecutionError::GenerationExhausted)?;
                self.retire_affinity_residency(&mut execution);
                execution.state = ThreadExecutionState::Runnable { generation };
                ThreadSchedulerAction::Queue {
                    key: self.key,
                    predecessor: Some(predecessor),
                    generation,
                    closing_authorized: true,
                }
            }
            ThreadExecutionState::Runnable { generation } => ThreadSchedulerAction::Queue {
                key: self.key,
                predecessor: None,
                generation,
                closing_authorized: false,
            },
            ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch,
                ..
            } => ThreadSchedulerAction::Kick {
                executor,
                executor_epoch,
                key: self.key,
                generation,
            },
            ThreadExecutionState::SwitchingOut { .. } => ThreadSchedulerAction::None,
            state => {
                execution.control_quantum = None;
                return Err(ThreadExecutionError::InvalidTransition {
                    operation: "scheduler_control_wake",
                    state,
                });
            }
        };
        drop(execution);
        self.revision.publish();
        crate::probes::hvpatch_scheduler_wake(
            self.key.serial.raw(),
            crate::probes::HvpatchSchedulerWakeKind::Control,
            found.probe_kind(),
            found.generation().map_or(0, ExecutionGeneration::raw),
            action.probe_generation(),
        );
        Ok(action)
    }

    pub fn finish_scheduler_control_quantum(
        &self,
        expected: ThreadKey,
    ) -> Result<SchedulerControlQuantum, ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        let mut execution = self.execution.lock();
        let quantum =
            execution
                .control_quantum
                .take()
                .ok_or(ThreadExecutionError::InvalidTransition {
                    operation: "finish_scheduler_control_quantum",
                    state: execution.state,
                })?;
        drop(execution);
        self.revision.publish();
        Ok(quantum)
    }

    pub fn scheduler_control_quantum(
        &self,
        expected: ThreadKey,
    ) -> Result<Option<SchedulerControlQuantum>, ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        Ok(self.execution.lock().control_quantum)
    }

    pub fn restore_scheduler_control_quantum(
        &self,
        expected: ThreadKey,
        quantum: SchedulerControlQuantum,
    ) -> Result<(), ThreadExecutionError> {
        if expected != self.key {
            return Err(ThreadExecutionError::SchedulerThreadMismatch {
                expected,
                actual: self.key,
            });
        }
        let mut execution = self.execution.lock();
        if !matches!(
            execution.state,
            ThreadExecutionState::Runnable { .. }
                | ThreadExecutionState::Running { .. }
                | ThreadExecutionState::SwitchingOut { .. }
        ) {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "restore_scheduler_control_quantum",
                state: execution.state,
            });
        }
        match execution.control_quantum {
            None
            | Some(SchedulerControlQuantum {
                blocked_reason: None,
                ..
            }) => {
                execution.control_quantum = Some(SchedulerControlQuantum {
                    requeue_pending: false,
                    ..quantum
                });
            }
            Some(existing) if existing.blocked_reason == quantum.blocked_reason => {
                execution.control_quantum = Some(SchedulerControlQuantum {
                    requeue_pending: false,
                    ..quantum
                });
            }
            Some(_) => {
                return Err(ThreadExecutionError::InvalidTransition {
                    operation: "restore_scheduler_control_quantum",
                    state: execution.state,
                });
            }
        }
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// Seed the first complete task snapshot after backend materialization.
    /// New, fork, clone, and exec-replacement objects all begin uninitialized,
    /// and no other state accepts this publication.
    pub fn publish_initial_task_state(
        &self,
        state: MigratableTaskState,
    ) -> Result<ExecutionGeneration, ThreadExecutionError> {
        state.validate_identity()?;
        let mut execution = self.execution.lock();
        if execution.state != ThreadExecutionState::Uninitialized {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "publish_initial_task_state",
                state: execution.state,
            });
        }
        let generation = ExecutionGeneration::INITIAL;
        execution.task_state = Some(Box::new(state));
        execution.blocked_continuation = None;
        execution.exec_invalidation_pending = false;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Runnable { generation };
        drop(execution);
        self.revision.publish();
        Ok(generation)
    }

    /// Atomically move the exact Runnable snapshot into one executor lease.
    pub fn claim_runnable(
        self: &Arc<Self>,
        executor: ExecutorId,
    ) -> Result<ThreadExecutionLease, ThreadExecutionError> {
        self.claim_runnable_inner(executor, None)
    }

    pub(in crate::kernel) fn claim_runnable_on_cpu(
        self: &Arc<Self>,
        executor: ExecutorId,
        cpu: carrick_hal::GuestCpuId,
    ) -> Result<ThreadExecutionLease, ThreadExecutionError> {
        self.claim_runnable_inner(executor, Some(cpu))
    }

    fn claim_runnable_inner(
        self: &Arc<Self>,
        executor: ExecutorId,
        cpu: Option<carrick_hal::GuestCpuId>,
    ) -> Result<ThreadExecutionLease, ThreadExecutionError> {
        let mut execution = self.execution.lock();
        let generation = match execution.state {
            ThreadExecutionState::Runnable { generation } => generation,
            state => {
                return Err(ThreadExecutionError::InvalidTransition {
                    operation: "claim_runnable",
                    state,
                });
            }
        };
        if let Some(cpu) = cpu
            && !self.affinity().is_allowed(cpu)
        {
            return Err(ThreadExecutionError::AffinityExcluded { cpu });
        }
        self.retire_affinity_residency(&mut execution);
        let executor_epoch = execution.next_executor_epoch;
        let next_executor_epoch = executor_epoch
            .checked_add(1)
            .ok_or(ThreadExecutionError::GenerationExhausted)?;
        let Some(task_state) = execution.task_state.take() else {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "claim_runnable_without_cpu_state",
                state: execution.state,
            });
        };
        let blocked_continuation = execution.blocked_continuation.take();
        execution.leased_continuation = blocked_continuation.as_ref().map(|owned| owned.id());
        execution.next_executor_epoch = next_executor_epoch;
        if let Some(quantum) = execution.control_quantum.as_mut() {
            quantum.requeue_pending = false;
        }
        execution.state = ThreadExecutionState::Running {
            generation,
            executor,
            executor_epoch,
            wake_pending: false,
        };
        drop(execution);
        self.revision.publish();
        Ok(ThreadExecutionLease {
            owner: Arc::downgrade(self),
            owner_key: self.key,
            generation,
            executor,
            executor_epoch,
            task_state: Some(task_state),
            blocked_continuation,
            settled: false,
        })
    }

    /// Transitional welded-thread wake path used until Task 3 installs the run
    /// queue. It claims only the exact blocked generation and never infers
    /// authority from a wake edge or host-thread slot.
    pub fn claim_blocked_for_transitional_executor(
        self: &Arc<Self>,
        executor: ExecutorId,
    ) -> Result<ThreadExecutionLease, ThreadExecutionError> {
        let mut execution = self.execution.lock();
        let generation = match execution.state {
            ThreadExecutionState::Blocked { generation, .. } => generation,
            state => {
                return Err(ThreadExecutionError::InvalidTransition {
                    operation: "claim_blocked_for_transitional_executor",
                    state,
                });
            }
        };
        let executor_epoch = execution.next_executor_epoch;
        execution.next_executor_epoch = executor_epoch
            .checked_add(1)
            .ok_or(ThreadExecutionError::GenerationExhausted)?;
        let Some(task_state) = execution.task_state.take() else {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "claim_blocked_without_cpu_state",
                state: execution.state,
            });
        };
        let blocked_continuation = execution.blocked_continuation.take();
        execution.leased_continuation = blocked_continuation.as_ref().map(|owned| owned.id());
        execution.state = ThreadExecutionState::Running {
            generation,
            executor,
            executor_epoch,
            wake_pending: false,
        };
        drop(execution);
        self.revision.publish();
        Ok(ThreadExecutionLease {
            owner: Arc::downgrade(self),
            owner_key: self.key,
            generation,
            executor,
            executor_epoch,
            task_state: Some(task_state),
            blocked_continuation,
            settled: false,
        })
    }

    /// Publish that the executor has begun saving the leased task state.
    pub fn begin_switch_out(
        &self,
        lease: &ThreadExecutionLease,
    ) -> Result<(), ThreadExecutionError> {
        self.validate_execution_lease_owner(lease)?;
        let mut execution = self.execution.lock();
        match execution.state {
            ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch,
                wake_pending,
            } if generation == lease.generation
                && executor == lease.executor
                && executor_epoch == lease.executor_epoch =>
            {
                self.retire_affinity_residency(&mut execution);
                execution.state = ThreadExecutionState::SwitchingOut {
                    generation,
                    executor,
                    executor_epoch,
                    wake_pending,
                };
            }
            _ => return Err(Self::stale_lease_error(lease)),
        }
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// Authenticate that `lease` is the exact currently running generation
    /// before a backend crosses a destructive save boundary.
    pub fn validate_running_execution_lease(
        &self,
        lease: &ThreadExecutionLease,
    ) -> Result<(), ThreadExecutionError> {
        self.validate_execution_lease_owner(lease)?;
        let execution = self.execution.lock();
        if matches!(
            execution.state,
            ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch,
                ..
            } if generation == lease.generation
                && executor == lease.executor
                && executor_epoch == lease.executor_epoch
        ) {
            Ok(())
        } else {
            Err(Self::stale_lease_error(lease))
        }
    }

    pub fn yield_from_executor(
        &self,
        lease: ThreadExecutionLease,
    ) -> ThreadExecutionSettlementResult {
        self.settle_execution_lease(lease, ExecutionSettlement::Runnable, false)
            .map(|_| ())
    }

    pub fn park_from_executor(
        &self,
        lease: ThreadExecutionLease,
        reason: BlockedReason,
    ) -> ThreadExecutionSettlementResult {
        self.settle_execution_lease(lease, ExecutionSettlement::Blocked(reason), false)
            .map(|_| ())
    }

    pub fn exit_from_executor(
        &self,
        lease: ThreadExecutionLease,
    ) -> ThreadExecutionSettlementResult {
        self.settle_execution_lease(lease, ExecutionSettlement::Exited, false)
            .map(|_| ())
    }

    pub fn exit_predecessor_for_exec(
        &self,
        lease: ThreadExecutionLease,
    ) -> Result<ExecConsumedPredecessorAuthority, (ThreadExecutionError, ThreadExecutionLease)>
    {
        let authority = ExecConsumedPredecessorAuthority {
            thread: lease.owner_key,
            generation: lease.generation,
            executor: lease.executor,
            executor_epoch: lease.executor_epoch,
        };
        self.settle_execution_lease(lease, ExecutionSettlement::Exited, false)
            .map(|_| authority)
    }

    pub(in crate::kernel) fn cancel_kernel_owned_continuation(
        &self,
        cause: crate::kernel::continuation::CancellationCause,
    ) -> Option<crate::kernel::continuation::CancellationReceipt> {
        let mut execution = self.execution.lock();
        // A shutdown request has not admitted this member's terminal exit.
        // Keep its native checkpoint for SIGKILL/control wake; ordinary host
        // services can still be cancelled to release their host waiters.
        if cause == crate::kernel::continuation::CancellationCause::ServiceShutdown
            && execution
                .blocked_continuation
                .as_ref()
                .is_some_and(|continuation| continuation.zone_wait().is_some())
        {
            return None;
        }
        let continuation = execution.blocked_continuation.take()?;
        let receipt = continuation.cancel(cause);
        if let ThreadExecutionState::Blocked {
            generation, reason, ..
        } = execution.state
        {
            self.retire_affinity_residency(&mut execution);
            execution.state = ThreadExecutionState::Blocked {
                generation,
                reason,
                continuation: None,
            };
        }
        self.signal_state.lock().set_active_wait_set(None);
        drop(execution);
        self.revision.publish();
        Some(receipt)
    }

    pub(crate) fn scheduler_yield_from_executor(
        &self,
        lease: ThreadExecutionLease,
    ) -> Result<ThreadSchedulerAction, (ThreadExecutionError, ThreadExecutionLease)> {
        self.settle_execution_lease(lease, ExecutionSettlement::Runnable, true)
    }

    pub(crate) fn scheduler_park_from_executor(
        &self,
        lease: ThreadExecutionLease,
        reason: BlockedReason,
    ) -> Result<ThreadSchedulerAction, (ThreadExecutionError, ThreadExecutionLease)> {
        self.settle_execution_lease(lease, ExecutionSettlement::Blocked(reason), true)
    }

    pub fn scheduler_park_continuation_from_executor(
        &self,
        lease: ThreadExecutionLease,
        reason: BlockedReason,
        continuation: crate::kernel::continuation::BlockedContinuation,
    ) -> Result<ThreadSchedulerAction, (ThreadExecutionError, ThreadExecutionLease)> {
        self.settle_execution_lease(
            lease,
            ExecutionSettlement::BlockedContinuation(reason, Box::new(continuation)),
            true,
        )
    }

    pub fn fail_from_executor(
        &self,
        mut lease: ThreadExecutionLease,
        reason: ExecutionFailure,
    ) -> ThreadExecutionSettlementResult {
        if let Err(error) = self.validate_execution_lease_owner(&lease) {
            return Err((error, lease));
        }
        let mut execution = self.execution.lock();
        if !Self::execution_state_matches_lease(execution.state, &lease) {
            let error = Self::stale_lease_error(&lease);
            return Err((error, lease));
        }
        let Some(generation) = lease.generation.next() else {
            return Err((ThreadExecutionError::GenerationExhausted, lease));
        };
        execution.leased_continuation = None;
        execution.task_state = None;
        let _ = lease.task_state.take();
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        cancel_continuation_slot(
            &mut lease.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed { generation, reason };
        lease.settled = true;
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// Fail the exact scheduler claim when a backend violated the scoped
    /// lease-return contract. The non-cloneable `RunnableThread` claim is the
    /// authority; no replacement lease is fabricated.
    pub(crate) fn fail_claimed_execution(
        &self,
        generation: ExecutionGeneration,
        executor: ExecutorId,
        executor_epoch: u64,
        reason: ExecutionFailure,
    ) -> Result<ExecutionGeneration, ThreadExecutionError> {
        let mut execution = self.execution.lock();
        if !matches!(
            execution.state,
            ThreadExecutionState::Running {
                generation: current,
                executor: current_executor,
                executor_epoch: current_epoch,
                ..
            } | ThreadExecutionState::SwitchingOut {
                generation: current,
                executor: current_executor,
                executor_epoch: current_epoch,
                ..
            } if current == generation
                && current_executor == executor
                && current_epoch == executor_epoch
        ) {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "fail_claimed_execution",
                state: execution.state,
            });
        }
        let successor = generation
            .next()
            .ok_or(ThreadExecutionError::GenerationExhausted)?;
        execution.task_state = None;
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed {
            generation: successor,
            reason,
        };
        drop(execution);
        self.revision.publish();
        Ok(successor)
    }

    /// Fail a task whose first backend snapshot could not be captured before a
    /// lease existed. No guessed or empty state is published.
    pub fn fail_uninitialized_snapshot(&self, reason: ExecutionFailure) {
        let mut execution = self.execution.lock();
        if execution.state != ThreadExecutionState::Uninitialized {
            return;
        }
        execution.task_state = None;
        execution.blocked_continuation = None;
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed {
            generation: ExecutionGeneration::INITIAL,
            reason,
        };
        drop(execution);
        self.revision.publish();
    }

    /// Fail the exact initial Runnable generation when bootstrap ownership
    /// cannot be transferred to a runner. This path has no executor lease and
    /// is valid only before scheduler publication.
    pub fn fail_runnable_generation(
        &self,
        expected: ExecutionGeneration,
        reason: ExecutionFailure,
    ) -> Result<(), ThreadExecutionError> {
        let mut execution = self.execution.lock();
        if !matches!(
            execution.state,
            ThreadExecutionState::Runnable { generation } if generation == expected
        ) {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "fail_runnable_generation",
                state: execution.state,
            });
        }
        execution.task_state = None;
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed {
            generation: expected,
            reason,
        };
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// Fail an exact dormant scheduler generation during carrier shutdown.
    /// A blocked task owns no executor lease, so this is the only typed path
    /// that can consume its saved task state and continuation without
    /// fabricating executor authority.
    pub(crate) fn fail_blocked_generation(
        &self,
        expected: ExecutionGeneration,
        reason: ExecutionFailure,
    ) -> Result<ExecutionGeneration, ThreadExecutionError> {
        let mut execution = self.execution.lock();
        if !matches!(
            execution.state,
            ThreadExecutionState::Blocked { generation, .. } if generation == expected
        ) {
            return Err(ThreadExecutionError::InvalidTransition {
                operation: "fail_blocked_generation",
                state: execution.state,
            });
        }
        let generation = expected
            .next()
            .ok_or(ThreadExecutionError::GenerationExhausted)?;
        execution.task_state = None;
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed { generation, reason };
        drop(execution);
        self.revision.publish();
        Ok(generation)
    }

    fn settle_execution_lease(
        &self,
        mut lease: ThreadExecutionLease,
        settlement: ExecutionSettlement,
        scheduler_owned: bool,
    ) -> Result<ThreadSchedulerAction, (ThreadExecutionError, ThreadExecutionLease)> {
        if let Err(error) = self.validate_execution_lease_owner(&lease) {
            return Err((error, lease));
        }
        let mut execution = self.execution.lock();
        if !Self::execution_state_matches_lease(execution.state, &lease) {
            let error = Self::stale_lease_error(&lease);
            return Err((error, lease));
        }
        let Some(generation) = lease.generation.next() else {
            return Err((ThreadExecutionError::GenerationExhausted, lease));
        };
        let wake_pending = matches!(
            execution.state,
            ThreadExecutionState::Running {
                wake_pending: true,
                ..
            } | ThreadExecutionState::SwitchingOut {
                wake_pending: true,
                ..
            }
        );
        let control_pending = execution
            .control_quantum
            .is_some_and(|quantum| quantum.requeue_pending);
        if wake_pending && !scheduler_owned && !matches!(settlement, ExecutionSettlement::Exited) {
            return Err((ThreadExecutionError::SchedulerSettlementRequired, lease));
        }
        execution.leased_continuation = None;
        let mut action = ThreadSchedulerAction::None;
        let mut settle_kind = match settlement {
            ExecutionSettlement::Runnable => crate::probes::HvpatchLeaseSettlementKind::Runnable,
            ExecutionSettlement::Blocked(_) => crate::probes::HvpatchLeaseSettlementKind::Blocked,
            ExecutionSettlement::BlockedContinuation(..) => {
                crate::probes::HvpatchLeaseSettlementKind::BlockedContinuation
            }
            ExecutionSettlement::Exited => crate::probes::HvpatchLeaseSettlementKind::Exited,
        };
        let mut settle_flags = 0_u32;
        if wake_pending {
            settle_flags |= crate::probes::HvpatchLeaseSettleFlag::WakePending.raw();
        }
        if control_pending {
            settle_flags |= crate::probes::HvpatchLeaseSettleFlag::ControlPending.raw();
        }
        if execution.exec_invalidation_pending {
            settle_kind = crate::probes::HvpatchLeaseSettlementKind::ExecInvalidated;
            execution.task_state = None;
            let _ = lease.task_state.take();
            cancel_continuation_slot(
                &mut execution.blocked_continuation,
                crate::kernel::continuation::CancellationCause::Exec,
            );
            cancel_continuation_slot(
                &mut lease.blocked_continuation,
                crate::kernel::continuation::CancellationCause::Exec,
            );
            self.retire_affinity_residency(&mut execution);
            execution.state = ThreadExecutionState::Exited { generation };
            execution.exec_invalidation_pending = false;
            execution.control_quantum = None;
            execution.native_record_wait = None;
        } else {
            let mut native_owner = self.native_execution_pending(&mut execution);
            if native_owner && control_pending {
                self.claim_native_control(&mut execution);
                native_owner = self.native_execution_pending(&mut execution);
            }
            let settlement = if native_owner && matches!(settlement, ExecutionSettlement::Runnable)
            {
                ExecutionSettlement::Blocked(BlockedReason::HostWait)
            } else {
                settlement
            };
            let wake_pending = wake_pending && !native_owner;
            let control_pending = control_pending && !native_owner;
            match settlement {
                ExecutionSettlement::Runnable => {
                    execution.task_state = lease.task_state.take();
                    execution.blocked_continuation =
                        Self::carry_continuation_through_lease(&mut lease);
                    self.retire_affinity_residency(&mut execution);
                    execution.state = ThreadExecutionState::Runnable { generation };
                    if scheduler_owned {
                        action = ThreadSchedulerAction::Queue {
                            key: self.key,
                            predecessor: Some(lease.generation),
                            generation,
                            closing_authorized: true,
                        };
                    }
                }
                ExecutionSettlement::Blocked(reason) => {
                    execution.task_state = lease.task_state.take();
                    execution.blocked_continuation =
                        Self::carry_continuation_through_lease(&mut lease);
                    let generic_wake_ready = wake_pending
                        && execution
                            .blocked_continuation
                            .as_ref()
                            .is_none_or(|continuation| continuation.accepts_scheduler_wake_now());
                    if generic_wake_ready || control_pending {
                        if control_pending
                            && execution.blocked_continuation.is_some()
                            && let Some(quantum) = execution.control_quantum.as_mut()
                            && quantum.blocked_reason.is_none()
                        {
                            quantum.blocked_reason = Some(reason);
                        }
                        if let Some(continuation) = execution.blocked_continuation.as_ref() {
                            if generic_wake_ready {
                                continuation.publish_ready_event(
                                    crate::kernel::continuation::ContinuationEvent::Ready,
                                );
                                settle_flags |=
                                    crate::probes::HvpatchLeaseSettleFlag::ContinuationReady.raw();
                            }
                        }
                        self.retire_affinity_residency(&mut execution);
                        execution.state = ThreadExecutionState::Runnable { generation };
                        action = ThreadSchedulerAction::Queue {
                            key: self.key,
                            predecessor: Some(lease.generation),
                            generation,
                            closing_authorized: true,
                        };
                    } else {
                        self.retire_affinity_residency(&mut execution);
                        execution.state = ThreadExecutionState::Blocked {
                            generation,
                            reason,
                            continuation: execution
                                .blocked_continuation
                                .as_deref()
                                .map(crate::kernel::continuation::BlockedContinuation::id),
                        };
                    }
                }
                ExecutionSettlement::BlockedContinuation(reason, continuation) => {
                    execution.task_state = lease.task_state.take();
                    let continuation_id = continuation.id();
                    // A zone record handed back while this thread was still
                    // settling found no registered continuation to make
                    // ready (its handback only left `wake_pending`): the
                    // host-owned record is the readiness, so publish it here.
                    let zone_ready = continuation
                        .zone_wait()
                        .is_some_and(|wait| crate::el1_zone::host_resume_ready(wait.record));
                    if zone_ready {
                        continuation.publish_ready_event(
                            crate::kernel::continuation::ContinuationEvent::Ready,
                        );
                    }
                    let generic_wake_ready =
                        (wake_pending || zone_ready) && continuation.accepts_scheduler_wake_now();
                    // A thread parked in the in-guest zone may run only once
                    // the host owns its record: a pending control quantum
                    // claims it first. If EL1 holds it, the claim kicked its
                    // vCPU slot, whose executor hands it back (publishing
                    // readiness); until then it stays blocked.
                    let control_pending = control_pending
                        && continuation.zone_wait().is_none_or(
                            |wait| match crate::el1_zone::claim(
                                wait.record,
                                None,
                                carrick_el1_abi::Handback::Control,
                            ) {
                                carrick_el1_abi::HostClaim::Deferred
                                | carrick_el1_abi::HostClaim::El1Held { .. } => false,
                                carrick_el1_abi::HostClaim::Claimed
                                | carrick_el1_abi::HostClaim::AlreadyHost
                                | carrick_el1_abi::HostClaim::Stale => {
                                    continuation.publish_ready_event(
                                        crate::kernel::continuation::ContinuationEvent::Ready,
                                    );
                                    true
                                }
                            },
                        );
                    if generic_wake_ready || control_pending {
                        if control_pending
                            && let Some(quantum) = execution.control_quantum.as_mut()
                            && quantum.blocked_reason.is_none()
                        {
                            quantum.blocked_reason = Some(reason);
                        }
                        if generic_wake_ready {
                            continuation.publish_ready_event(
                                crate::kernel::continuation::ContinuationEvent::Ready,
                            );
                            settle_flags |=
                                crate::probes::HvpatchLeaseSettleFlag::ContinuationReady.raw();
                        }
                        self.retire_affinity_residency(&mut execution);
                        execution.state = ThreadExecutionState::Runnable { generation };
                        action = ThreadSchedulerAction::Queue {
                            key: self.key,
                            predecessor: Some(lease.generation),
                            generation,
                            closing_authorized: true,
                        };
                    } else {
                        self.retire_affinity_residency(&mut execution);
                        execution.state = ThreadExecutionState::Blocked {
                            generation,
                            reason,
                            continuation: Some(continuation_id),
                        };
                    }
                    execution.blocked_continuation = Some(continuation);
                    let _ = lease.blocked_continuation.take();
                }
                ExecutionSettlement::Exited => {
                    execution.task_state = None;
                    let _ = lease.task_state.take();
                    cancel_continuation_slot(
                        &mut execution.blocked_continuation,
                        crate::kernel::continuation::CancellationCause::ThreadExit,
                    );
                    cancel_continuation_slot(
                        &mut lease.blocked_continuation,
                        crate::kernel::continuation::CancellationCause::ThreadExit,
                    );
                    self.retire_affinity_residency(&mut execution);
                    execution.state = ThreadExecutionState::Exited { generation };
                    execution.control_quantum = None;
                    execution.native_record_wait = None;
                }
            }
        }
        lease.settled = true;
        drop(execution);
        self.revision.publish();
        crate::probes::hvpatch_lease_settle(
            self.key.serial.raw(),
            settle_kind,
            settle_flags,
            lease.generation.raw(),
            generation.raw(),
        );
        Ok(action)
    }

    /// Move an unconsumed continuation out of a settling lease, re-stamping
    /// its authority to that lease so the succession `resume_continuation`
    /// checks counts from the lease that actually held it.
    fn carry_continuation_through_lease(
        lease: &mut ThreadExecutionLease,
    ) -> Option<Box<crate::kernel::continuation::BlockedContinuation>> {
        let mut continuation = lease.blocked_continuation.take()?;
        continuation.carry_through_lease(lease.generation);
        Some(continuation)
    }

    fn validate_execution_lease_owner(
        &self,
        lease: &ThreadExecutionLease,
    ) -> Result<(), ThreadExecutionError> {
        let exact_owner = lease
            .owner
            .upgrade()
            .is_some_and(|owner| std::ptr::eq(self, owner.as_ref()));
        if lease.owner_key != self.key || !exact_owner {
            return Err(ThreadExecutionError::LeaseOwnerMismatch {
                expected: self.key,
                actual: lease.owner_key,
            });
        }
        Ok(())
    }

    fn execution_state_matches_lease(
        state: ThreadExecutionState,
        lease: &ThreadExecutionLease,
    ) -> bool {
        matches!(
            state,
            ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch,
                ..
            } | ThreadExecutionState::SwitchingOut {
                generation,
                executor,
                executor_epoch,
                ..
            } if generation == lease.generation
                && executor == lease.executor
                && executor_epoch == lease.executor_epoch
        )
    }

    const fn stale_lease_error(lease: &ThreadExecutionLease) -> ThreadExecutionError {
        ThreadExecutionError::StaleLease {
            generation: lease.generation,
            executor: lease.executor,
            executor_epoch: lease.executor_epoch,
        }
    }

    fn fail_unsettled_execution_lease(
        &self,
        lease: &ThreadExecutionLease,
    ) -> Result<(), ThreadExecutionError> {
        let mut execution = self.execution.lock();
        if !Self::execution_state_matches_lease(execution.state, lease) {
            // FAIL LOUD instead of silently skipping: an unsettled lease
            // whose thread no longer matches leaves the thread PERMANENTLY
            // in its current transient state with no owner — the frozen
            // futexforkrequeue guests show exactly ten SwitchingOut
            // task_state=false threads, one per executor, created by this
            // silent return. Name the pair so the abandoning path is
            // attributable.
            eprintln!(
                "carrick: WARN: unsettled execution lease dropped for thread                  {:?} but state {:?} does not match lease (executor={:?}                  epoch={} generation={:?}) — thread left unowned",
                self.key, execution.state, lease.executor, lease.executor_epoch, lease.generation
            );
            return Ok(());
        }
        let Some(generation) = lease.generation.next() else {
            return Err(ThreadExecutionError::GenerationExhausted);
        };
        execution.task_state = None;
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::ServiceShutdown,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Failed {
            generation,
            reason: ExecutionFailure::UnsettledLeaseDropped {
                executor: lease.executor,
                executor_epoch: lease.executor_epoch,
            },
        };
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// Invalidate the old image at exec publication. The replacement starts
    /// independently at `Uninitialized` and must receive freshly materialized
    /// entry state before it can be claimed.
    pub(in crate::kernel) fn invalidate_execution_for_exec(
        &self,
    ) -> Result<(), ThreadExecutionError> {
        let mut execution = self.execution.lock();
        if matches!(execution.state, ThreadExecutionState::Exited { .. }) {
            return Ok(());
        }
        if matches!(execution.state, ThreadExecutionState::SwitchingOut { .. }) {
            execution.exec_invalidation_pending = true;
            drop(execution);
            self.revision.publish();
            return Ok(());
        }
        let Some(generation) = execution
            .state
            .generation()
            .unwrap_or(ExecutionGeneration::INITIAL)
            .next()
        else {
            return Err(ThreadExecutionError::GenerationExhausted);
        };
        execution.task_state = None;
        cancel_continuation_slot(
            &mut execution.blocked_continuation,
            crate::kernel::continuation::CancellationCause::Exec,
        );
        execution.exec_invalidation_pending = false;
        execution.control_quantum = None;
        self.retire_affinity_residency(&mut execution);
        execution.state = ThreadExecutionState::Exited { generation };
        drop(execution);
        self.revision.publish();
        Ok(())
    }

    /// This thread's `KEY_SPEC_THREAD_KEYRING`, or `None` if it has never
    /// needed one.
    pub fn thread_keyring(&self) -> Option<KeySerial> {
        *self.thread_keyring.lock()
    }

    /// Materialise-or-read this thread's keyring under the thread lock, so two
    /// racing `KEYCTL_GET_KEYRING_ID(KEY_SPEC_THREAD_KEYRING, 1)` calls cannot
    /// leave the thread with two keyrings and leak the first — the shape
    /// `keyctl04` (CVE-2017-7472) checks for.
    pub fn with_thread_keyring<R>(&self, f: impl FnOnce(&mut Option<KeySerial>) -> R) -> R {
        f(&mut self.thread_keyring.lock())
    }

    /// Answer `generation` with this thread's exact architectural state. Only
    /// the thread itself may call this, from a safe point where its register
    /// file is readable.
    pub fn publish_crash_registers(
        &self,
        generation: CrashCaptureGeneration,
        registers: carrick_hal::Aarch64CoreRegisters,
    ) {
        *self.crash_vote.lock() = Some((
            generation,
            CrashRegisterVote::Published(Box::new(registers)),
        ));
        self.revision.publish();
    }

    /// Answer `generation` with "I cannot publish".
    ///
    /// Used by the park paths that reach the task-local quiesce barrier
    /// WITHOUT a readable register file — a thread waiting for a vCPU lease,
    /// or one parked while a sibling materialises. It will not resume before
    /// the barrier drops, so it can never publish for this generation, and a
    /// collector that kept waiting for it would time out and publish no core
    /// at all. An already-published vote wins: publishing then parking must
    /// not retract the register file.
    pub fn withdraw_from_crash_capture(&self, generation: CrashCaptureGeneration) {
        let mut vote = self.crash_vote.lock();
        if matches!(vote.as_ref(), Some((published, _)) if *published == generation) {
            return;
        }
        *vote = Some((generation, CrashRegisterVote::Withdrawn));
        self.revision.publish();
    }

    /// This thread's vote for `generation`, or `None` if it has not answered.
    pub(crate) fn crash_vote(
        &self,
        generation: CrashCaptureGeneration,
    ) -> Option<CrashRegisterVote> {
        self.crash_vote
            .lock()
            .as_ref()
            .filter(|(voted, _)| *voted == generation)
            .map(|(_, vote)| vote.clone())
    }

    /// Stash exact architectural registers when parking/suspending.
    pub fn stash_parked_registers(&self, registers: carrick_hal::Aarch64CoreRegisters) {
        *self.parked_registers.lock() = Some(registers);
    }

    /// Read stashed parked registers if present.
    pub(crate) fn parked_registers(&self) -> Option<carrick_hal::Aarch64CoreRegisters> {
        *self.parked_registers.lock()
    }

    /// Mint the exact generation owned by this live executor quantum.
    pub(super) fn enter_crash_safe_point_participation_raw(
        self: &Arc<Self>,
    ) -> Result<CrashSafePointParticipation, CrashSafePointParticipationError> {
        let raw = self
            .next_crash_safe_point_participation
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                next.checked_add(1)
            })
            .map_err(|_| CrashSafePointParticipationError::IdentityExhausted {
                thread: self.key,
            })?;
        let id = CrashSafePointParticipationId(
            NonZeroU64::new(raw)
                .ok_or(CrashSafePointParticipationError::IdentityExhausted { thread: self.key })?,
        );
        self.crash_safe_point_participant
            .compare_exchange(0, id.0.get(), Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| CrashSafePointParticipationError::AlreadyActive { thread: self.key })?;
        Ok(CrashSafePointParticipation {
            thread: Arc::clone(self),
            id,
        })
    }

    fn release_crash_safe_point_participation(
        &self,
        id: CrashSafePointParticipationId,
    ) -> CrashSafePointRelease {
        match self.crash_safe_point_participant.compare_exchange(
            id.0.get(),
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => CrashSafePointRelease::Released,
            Err(0) => CrashSafePointRelease::AlreadyRevoked,
            Err(_) => CrashSafePointRelease::Superseded,
        }
    }

    /// Revoke participation as the exact thread leaves the task graph. Its
    /// eventual stale guard observes zero and cannot affect a successor.
    pub(super) fn revoke_crash_safe_point_participation(&self) {
        self.crash_safe_point_participant.swap(0, Ordering::AcqRel);
    }

    /// Can this thread still reach a crash safe point?
    pub fn is_crash_safe_point_participant(&self) -> bool {
        self.crash_safe_point_participant.load(Ordering::Acquire) != 0
    }

    /// Guest USER CPU (µs) accumulated across every execution interval.
    pub fn cpu_us(&self) -> u64 {
        self.cpu_accounting.user_ns.load(Ordering::Acquire) / 1000
    }

    /// Mark this thread as executing guest code from now until its next
    /// [`Self::charge_user_ns`], which commits the run and closes the interval.
    pub fn begin_guest_run(&self) {
        self.cpu_accounting
            .active_since_ns
            .store(guest_run_clock_ns().max(1), Ordering::Release);
    }

    /// Charge guest execution CPU directly to this logical thread and close
    /// any open guest-run interval. Executor slots are intentionally not
    /// accounting identities.
    pub fn charge_user_ns(&self, delta_ns: u64) {
        if delta_ns != 0 {
            self.cpu_accounting
                .user_ns
                .fetch_add(delta_ns, Ordering::AcqRel);
        }
        self.cpu_accounting
            .active_since_ns
            .store(0, Ordering::Release);
    }

    /// Guest USER CPU (ns) including the guest run this thread is inside right
    /// now, if any. The committed total alone lags a spinning guest by the
    /// whole of its current run.
    pub fn cpu_ns_including_active(&self) -> u64 {
        self.sample_cpu_including_active().cpu_ns
    }

    /// [`Self::cpu_ns_including_active`] plus whether the thread is inside a
    /// guest run right now (so the figure is still growing).
    pub fn sample_cpu_including_active(&self) -> ThreadCpuSample {
        let committed = self.cpu_accounting.user_ns.load(Ordering::Acquire);
        let since = self.cpu_accounting.active_since_ns.load(Ordering::Acquire);
        if since == 0 {
            ThreadCpuSample {
                cpu_ns: committed,
                running_guest: false,
            }
        } else {
            ThreadCpuSample {
                cpu_ns: committed.saturating_add(guest_run_clock_ns().saturating_sub(since)),
                running_guest: true,
            }
        }
    }

    /// Guest SYSTEM CPU (µs) this thread has accumulated — carrick's own CPU
    /// spent servicing this thread's syscalls. See `system_ns`.
    pub fn system_cpu_us(&self) -> u64 {
        self.flush_open_system_charge();
        self.cpu_accounting.system_ns.load(Ordering::Acquire) / 1000
    }

    /// Guest SYSTEM CPU (ns) this thread has accumulated.
    pub fn system_cpu_ns(&self) -> u64 {
        self.flush_open_system_charge();
        self.cpu_accounting.system_ns.load(Ordering::Acquire)
    }

    /// Open — or keep open — this host thread's system-CPU charge window for
    /// this logical thread.
    ///
    /// Called at the outermost dispatch scope of every guest syscall. When the
    /// window already belongs to this exact thread (the overwhelmingly common
    /// case: an executor residency services many syscalls for one logical
    /// thread) this is a pointer comparison and costs NO host syscall. It
    /// samples the host CPU clock only when the charged identity changes,
    /// committing the departing thread's accrual first — an `execve` that
    /// replaces the thread object mid-residency lands on that path.
    pub fn open_system_charge_window(self: &ThreadRef) {
        let already_current = SYSTEM_CHARGE_WINDOW.with(|window| {
            window
                .borrow()
                .as_ref()
                .and_then(|window| window.live())
                .is_some_and(|live| Arc::ptr_eq(&live, self))
        });
        if already_current {
            return;
        }
        // The charged identity is changing, so the departing window has to be
        // settled before the clock reading is reused as the new baseline.
        close_system_charge_window();
        let opened = SystemChargeWindow {
            thread: Arc::downgrade(self),
            opened_at_host_cpu_ns: carrick_host::guest_cpu::this_thread_cpu_ns(),
            opened_at_wall_ns: guest_run_clock_ns(),
            opened_at_user_ns: self.cpu_ns_including_active(),
            charged_ns: 0,
        };
        SYSTEM_CHARGE_WINDOW.with(|window| *window.borrow_mut() = Some(opened));
    }

    /// Commit what this host thread has burned so far in an open charge window
    /// that belongs to THIS logical thread, and restart the window from now.
    ///
    /// Every read of the counter goes through here, so a guest asking for its
    /// own `getrusage`/`times`/`CLOCK_THREAD_CPUTIME_ID` sees the service time
    /// of the residency it is inside rather than only what earlier residencies
    /// committed. A read from any OTHER host thread cannot sample this thread's
    /// CPU clock and so still reports the committed total — the same lag a
    /// peer read has always had while a syscall is in flight.
    fn flush_open_system_charge(&self) {
        let delta_ns = SYSTEM_CHARGE_WINDOW.with(|window| {
            let mut window = window.borrow_mut();
            let Some(open) = window.as_mut() else {
                return 0;
            };
            let Some(live) = open.live() else {
                return 0;
            };
            if !std::ptr::eq(Arc::as_ptr(&live), self as *const Self) {
                return 0;
            }
            let (uncommitted_ns, accrued_ns) = open.pending(&live);
            open.charged_ns = accrued_ns;
            uncommitted_ns
        });
        self.charge_system_ns(delta_ns);
    }

    /// Guest USER + SYSTEM CPU (ns) including any active guest run.
    pub fn total_cpu_ns_including_active(&self) -> u64 {
        self.cpu_ns_including_active()
            .saturating_add(self.system_cpu_ns())
    }

    /// Commit `delta_ns` of syscall-service CPU to this thread.
    ///
    /// The delta is measured on the host thread's own CPU clock, so time a
    /// syscall spends BLOCKED contributes nothing, exactly as on Linux. The
    /// callers are the charge window (`open_system_charge_window`,
    /// `flush_open_system_charge`, `close_system_charge_window`) and any
    /// backend whose executor returns a non-zero `ExecutorCpuReceipt`.
    pub fn charge_system_ns(&self, delta_ns: u64) {
        if delta_ns != 0 {
            self.cpu_accounting
                .system_ns
                .fetch_add(delta_ns, Ordering::AcqRel);
        }
    }

    pub const fn registry_id(&self) -> ThreadId {
        self.registry_id
    }

    pub const fn task_key(&self) -> TaskKey {
        self.task_key
    }

    /// Copy of the live signal state. The blocked mask and altstack are read
    /// from the control slot, their only storage.
    pub fn signal_state(&self) -> ThreadSignalState {
        let mut snapshot = self.signal_state.lock().clone();
        self.overlay_masks(&mut snapshot);
        snapshot
    }

    pub fn may_have_pending_signals(&self) -> bool {
        self.control.pending().load().0 != 0
    }

    /// Pin the authoritative slot across execution-lane publication and retirement.
    pub fn control_lease(&self) -> super::ThreadControlLease {
        self.control.clone()
    }

    /// The sole storage for affinity, signal mask, altstack and robust-list head.
    pub fn control_slot(&self) -> &ThreadControlSlot {
        &self.control
    }

    /// Mirror only the retained CPL0 owner's pending projection for host wait
    /// readiness. The producer refreshes it at each stopped boundary.
    pub fn set_retained_native_pending_mirror(&self, pending: PendingSignals) {
        self.retained_native_pending_mirror
            .store(pending.0, Ordering::SeqCst);
    }

    pub(crate) fn projected_native_pending(&self) -> PendingSignals {
        PendingSignals(
            self.control.pending().load().0
                | self.retained_native_pending_mirror.load(Ordering::SeqCst),
        )
    }

    /// Current blocked mask, ordered after process-pending publication.
    pub fn blocked_mask(&self) -> SigSet {
        SigSet::from_raw(self.control.blocked_after_pending_publication().0)
    }

    /// Masker half of the Dekker pair: install `new`, then read the pending
    /// summary. Returns `(old mask, pending)`; the caller must serve with
    /// work when `pending` holds a bit that `new` does not block.
    pub fn store_blocked(&self, new: SigSet) -> (SigSet, SigSet) {
        let (old, pending) = self
            .control
            .store_blocked_then_read_pending(BlockedMask(new.raw()), self.control.pending());
        (SigSet::from_raw(old.0), SigSet::from_raw(pending.0))
    }

    /// Sender half of the Dekker pair: post `bits` to the pending summary,
    /// then read the blocked mask. A signal the returned mask does not block
    /// is the sender's to deliver; a blocked one is the masker's to find.
    pub fn post_pending_read_blocked(&self, bits: SigSet) -> SigSet {
        if bits.contains(carrick_abi::LINUX_SIGKILL) {
            use carrick_el1_abi::Lifecycle;
            self.control
                .lifecycle()
                .process_exit_custody()
                .publish_cancellation(carrick_core::terminal::ProcessCancellation::FatalSignal);
        }
        let blocked = self
            .control
            .carrier_pending()
            .post_then_read_blocked(PendingSignals(bits.raw()), &self.control);
        SigSet::from_raw(blocked.0)
    }

    /// Retire `bits` from the pending summary (delivery consumed them).
    pub fn clear_pending_summary(&self, bits: SigSet) {
        self.control
            .carrier_pending()
            .clear(PendingSignals(bits.raw()));
    }

    /// Current `sigaltstack`; `None` is disabled.
    pub fn altstack(&self) -> Option<LinuxSigaltstack> {
        altstack_from_slot(self.control.read_altstack())
    }

    /// Install the `sigaltstack`. Callers hold `signal_state`, the single
    /// writer the slot's seqlock requires.
    fn write_altstack(&self, altstack: Option<LinuxSigaltstack>) {
        self.control.write_altstack(altstack_to_slot(altstack));
    }

    /// Record `set_robust_list(head, len)`.
    pub fn set_robust_list(&self, head: u64, len: u32) {
        self.control.set_robust_list(head, len);
    }

    /// `(head, len)` last passed to `set_robust_list`; `(0, 0)` if never set.
    pub fn robust_list(&self) -> (u64, u32) {
        self.control.robust_list()
    }

    /// Load the slot's masks into `state` so a closure sees them.
    fn overlay_masks(&self, state: &mut ThreadSignalState) {
        state.set_blocked(self.blocked_mask());
        state.set_altstack(self.altstack());
    }

    /// Write `state`'s masks back to the slot when they changed, then reset
    /// `state`'s copy so the live mutex value never holds mask authority.
    fn commit_masks(
        &self,
        state: &mut ThreadSignalState,
        loaded: (SigSet, Option<LinuxSigaltstack>),
    ) {
        if state.blocked() != loaded.0 {
            let _ = self.store_blocked(state.blocked());
        }
        if state.altstack() != loaded.1 {
            self.write_altstack(state.altstack());
        }
        state.set_blocked(SigSet::EMPTY);
        state.set_altstack(None);
    }

    pub fn replace_signal_state(&self, replacement: ThreadSignalState) {
        let mut state = self.signal_state.lock();
        let _ = self.store_blocked(replacement.blocked());
        self.write_altstack(replacement.altstack());
        let mut replacement = replacement;
        replacement.set_blocked(SigSet::EMPTY);
        replacement.set_altstack(None);
        *state = replacement;
        self.publish_pending(state.pending());
        self.revision.publish();
    }

    pub fn update_signal_state<R>(&self, operation: impl FnOnce(&mut ThreadSignalState) -> R) -> R {
        let mut state = self.signal_state.lock();
        let loaded = (self.blocked_mask(), self.altstack());
        state.set_blocked(loaded.0);
        state.set_altstack(loaded.1);
        let result = operation(&mut state);
        self.commit_masks(&mut state, loaded);
        self.publish_signal_state(&state);
        result
    }

    /// Publish `state`'s pending set to the lock-free summary and bump the
    /// revision. The caller holds `signal_state`.
    pub(in crate::kernel) fn publish_signal_state(&self, state: &ThreadSignalState) {
        self.publish_pending(state.pending());
        self.revision.publish();
        debug_assert_eq!(
            self.control.carrier_pending().load().0,
            state.pending().raw()
        );
    }

    /// Make the summary equal `pending`. Newly pending bits are posted first
    /// (sender half of the Dekker pair), then retired bits are cleared, so a
    /// lock-free reader never sees a still-pending signal missing. Only
    /// callers holding `signal_state` write the summary.
    fn publish_pending(&self, pending: SigSet) {
        let current = self.control.carrier_pending().load().0;
        let added = pending.raw() & !current;
        let removed = current & !pending.raw();
        if added != 0 {
            let _blocked = self.post_pending_read_blocked(SigSet::from_raw(added));
        }
        if removed != 0 {
            self.clear_pending_summary(SigSet::from_raw(removed));
        }
    }

    /// A control slot seeded from a detached value before the thread is
    /// visible to any sender.
    fn new_control(
        task: &Task,
        key: ThreadKey,
        seed: &ThreadSignalState,
        affinity: CpuAffinity,
    ) -> super::ThreadControlLease {
        let slot = task.allocate_thread_control(key);
        slot.initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(
            affinity.words(),
        ));
        slot.init_blocked(BlockedMask(seed.blocked().raw()));
        slot.write_altstack(altstack_to_slot(seed.altstack()));
        slot
    }

    /// The value the mutex holds: everything but the masks, which only the
    /// slot owns.
    fn live_state(seed: &ThreadSignalState) -> ThreadSignalState {
        let mut live = seed.clone();
        live.set_blocked(SigSet::EMPTY);
        live.set_altstack(None);
        live
    }

    pub fn bind_runner(self: &Arc<Self>) -> Result<ThreadRunner, ObjectGraphError> {
        self.runner_gate.bind(self.key, Arc::clone(self))
    }

    pub(in crate::kernel) fn transfer_runner_to(
        &self,
        replacement: &ThreadRef,
    ) -> Result<(), ThreadExecutionError> {
        debug_assert!(Arc::ptr_eq(&self.runner_gate, &replacement.runner_gate));
        self.invalidate_execution_for_exec()?;
        self.runner_gate.transfer_owner(self.key, replacement.key);
        Ok(())
    }

    pub fn task(&self) -> Option<TaskRef> {
        self.task.upgrade()
    }

    pub(in crate::kernel) fn resources(&self) -> Arc<ThreadResources> {
        self.resources.load_full()
    }

    pub(crate) fn fs_context(&self) -> Arc<crate::kernel::FsContext> {
        self.resources.load_full().fs_context()
    }

    pub(in crate::kernel) fn snapshot_signal_until(
        &self,
        deadline: std::time::Instant,
    ) -> Option<(u64, ThreadSignalState)> {
        let state = self.signal_state.try_lock_until(deadline)?;
        let mut snapshot = state.clone();
        self.overlay_masks(&mut snapshot);
        Some((self.revision.load(), snapshot))
    }

    pub(in crate::kernel) fn revision(&self) -> u64 {
        self.revision.load()
    }

    pub(in crate::kernel) fn replace_resources(
        &self,
        replacement: Arc<ThreadResources>,
    ) -> Arc<ThreadResources> {
        let files = replacement.files().id();
        let previous = self.resources.swap(replacement);
        self.revision.publish();
        // A vCPU running this thread must see its current file table: EL1
        // resolves fds through it (exec's close-on-exec successor, unshare,
        // close_range all replace it here).
        crate::el1_delegation::update_current_task_file_table_for_task(
            carrick_el1_abi::El1TaskId::from_linux_tid(self.key().tid.raw()),
            files.raw(),
        );
        previous
    }

    pub(in crate::kernel) fn runner_gate(&self) -> Arc<RunnerGate> {
        Arc::clone(&self.runner_gate)
    }

    pub(in crate::kernel) fn accepts_unhandled_signal(&self, signal: LinuxSignal) -> bool {
        if self.blocked_mask().contains(signal.raw()) {
            return true;
        }
        if let Some(continuation) = self.execution.lock().blocked_continuation.as_ref() {
            if continuation.is_waiting_for_signal(signal) {
                return true;
            }
        }
        false
    }

    pub(in crate::kernel) fn prepare(
        task: &Arc<Task>,
        key: ThreadKey,
        registry_id: ThreadId,
        resources: Arc<ThreadResources>,
        affinity: CpuAffinity,
    ) -> ThreadRef {
        Arc::new(Thread {
            key,
            registry_id,
            task_key: task.key(),
            task: Arc::downgrade(task),
            resources: ArcSwap::new(resources),
            signal_state: Mutex::new(ThreadSignalState::default()),
            control: Self::new_control(task, key, &ThreadSignalState::default(), affinity),
            retained_native_pending_mirror: AtomicU64::new(0),
            revision: ObjectRevision::new(),
            runner_gate: Arc::new(RunnerGate::new(key)),
            start_gate_open: AtomicBool::new(true),
            start_gate_proof_generation: AtomicU64::new(0),
            child_tid_cleared_in_zone: AtomicBool::new(false),
            execution: Mutex::new(ThreadExecutionRecord::uninitialized()),
            cpu_accounting: Arc::new(ThreadCpuAccounting::default()),
            crash_vote: Mutex::new(None),
            parked_registers: Mutex::new(None),
            crash_safe_point_participant: AtomicU64::new(0),
            next_crash_safe_point_participation: AtomicU64::new(1),
            thread_keyring: Mutex::new(None),
            last_cpu: AtomicU32::new(u32::MAX),
        })
    }

    pub(in crate::kernel) fn prepare_clone_control(
        task: &Task,
        key: ThreadKey,
        blocked: SigSet,
        affinity: CpuAffinity,
    ) -> super::ThreadControlLease {
        Self::new_control(
            task,
            key,
            &ThreadSignalState::for_clone_thread(blocked),
            affinity,
        )
    }

    pub(in crate::kernel) fn prepare_clone(
        task: &Arc<Task>,
        registry_id: ThreadId,
        resources: Arc<ThreadResources>,
        control: super::ThreadControlLease,
        caller_affinity: CpuAffinity,
    ) -> ThreadRef {
        let (_, key) = control.identity();
        let prepared = task.owns_thread_control(&control)
            && if control.entry().is_some() {
                control.initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(
                    caller_affinity.words(),
                ));
                true
            } else {
                control
                    .set_affinity(carrick_core::affinity::CpuAffinity::from_words(
                        caller_affinity.words(),
                    ))
                    .is_ok()
            };
        if !prepared {
            carrick_fatal!(
                "thread::control",
                "adoption crossed control owner or live affinity residency"
            );
        }
        Arc::new(Thread {
            key,
            registry_id,
            task_key: task.key(),
            task: Arc::downgrade(task),
            resources: ArcSwap::new(resources),
            signal_state: Mutex::new(ThreadSignalState::default()),
            control,
            retained_native_pending_mirror: AtomicU64::new(0),
            revision: ObjectRevision::new(),
            runner_gate: Arc::new(RunnerGate::new(key)),
            start_gate_open: AtomicBool::new(false),
            start_gate_proof_generation: AtomicU64::new(0),
            child_tid_cleared_in_zone: AtomicBool::new(false),
            execution: Mutex::new(ThreadExecutionRecord::uninitialized()),
            cpu_accounting: Arc::new(ThreadCpuAccounting::default()),
            crash_vote: Mutex::new(None),
            parked_registers: Mutex::new(None),
            crash_safe_point_participant: AtomicU64::new(0),
            next_crash_safe_point_participation: AtomicU64::new(1),
            thread_keyring: Mutex::new(None),
            last_cpu: AtomicU32::new(u32::MAX),
        })
    }

    pub(in crate::kernel) fn prepare_fork(
        task: &Arc<Task>,
        key: ThreadKey,
        registry_id: ThreadId,
        resources: Arc<ThreadResources>,
        caller_signal_state: ThreadSignalState,
        caller_affinity: CpuAffinity,
    ) -> ThreadRef {
        let seed = &ThreadSignalState::for_fork(&caller_signal_state);
        Arc::new(Thread {
            key,
            registry_id,
            task_key: task.key(),
            task: Arc::downgrade(task),
            resources: ArcSwap::new(resources),
            signal_state: Mutex::new(Self::live_state(seed)),
            control: Self::new_control(task, key, seed, caller_affinity),
            retained_native_pending_mirror: AtomicU64::new(0),
            revision: ObjectRevision::new(),
            runner_gate: Arc::new(RunnerGate::new(key)),
            start_gate_open: AtomicBool::new(false),
            start_gate_proof_generation: AtomicU64::new(0),
            child_tid_cleared_in_zone: AtomicBool::new(false),
            execution: Mutex::new(ThreadExecutionRecord::uninitialized()),
            cpu_accounting: Arc::new(ThreadCpuAccounting::default()),
            crash_vote: Mutex::new(None),
            parked_registers: Mutex::new(None),
            crash_safe_point_participant: AtomicU64::new(0),
            next_crash_safe_point_participation: AtomicU64::new(1),
            thread_keyring: Mutex::new(None),
            last_cpu: AtomicU32::new(u32::MAX),
        })
    }

    pub(in crate::kernel) fn prepare_exec(
        task: &Arc<Task>,
        key: ThreadKey,
        registry_id: ThreadId,
        resources: Arc<ThreadResources>,
        caller: &ThreadRef,
    ) -> ThreadRef {
        let seed = &crate::kernel::ThreadSignalState::for_exec(&caller.signal_state());
        let thread = Arc::new(Thread {
            key,
            registry_id,
            task_key: task.key(),
            task: Arc::downgrade(task),
            resources: ArcSwap::new(resources),
            signal_state: Mutex::new(Self::live_state(seed)),
            control: Self::new_control(task, key, seed, caller.affinity()),
            retained_native_pending_mirror: AtomicU64::new(0),
            revision: ObjectRevision::new(),
            runner_gate: Arc::clone(&caller.runner_gate),
            start_gate_open: AtomicBool::new(true),
            start_gate_proof_generation: AtomicU64::new(0),
            child_tid_cleared_in_zone: AtomicBool::new(false),
            execution: Mutex::new(ThreadExecutionRecord::uninitialized()),
            cpu_accounting: Arc::clone(&caller.cpu_accounting),
            crash_vote: Mutex::new(None),
            parked_registers: Mutex::new(None),
            crash_safe_point_participant: AtomicU64::new(0),
            next_crash_safe_point_participation: AtomicU64::new(1),
            thread_keyring: Mutex::new(None),
            last_cpu: AtomicU32::new(u32::MAX),
        });
        thread.publish_pending(seed.pending());
        thread
    }
}

/// A disabled altstack is stored as `SS_DISABLE`; an enabled one keeps its
/// `ss_sp`/`ss_size` with `ss_flags` (0 once validated). A zeroed slot
/// therefore decodes as enabled-and-empty, so every `Thread` constructor
/// seeds the slot explicitly.
fn altstack_to_slot(altstack: Option<LinuxSigaltstack>) -> AltStack {
    match altstack {
        None => AltStack {
            sp: 0,
            size: 0,
            flags: carrick_abi::LINUX_SS_DISABLE as u32,
        },
        Some(stack) => AltStack {
            sp: stack.ss_sp,
            size: stack.ss_size,
            flags: stack.ss_flags as u32,
        },
    }
}

fn altstack_from_slot(slot: AltStack) -> Option<LinuxSigaltstack> {
    if u64::from(slot.flags) & carrick_abi::LINUX_SS_DISABLE != 0 {
        return None;
    }
    Some(LinuxSigaltstack {
        ss_sp: slot.sp,
        ss_flags: slot.flags as i32,
        __pad: 0,
        ss_size: slot.size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::container::{Container, LaunchContext, RunId};
    use crate::kernel::ids::{ChildExitSignal, ObjectIdRegistry};
    use crate::kernel::objects::process::Mm;
    use crate::kernel::objects::signal::Sighand;
    use crate::kernel::objects::{Credentials, FileTable, FsContext, TaskIdentity};

    struct Fixture {
        _ids: ObjectIdRegistry,
        _task: TaskRef,
        leader: ThreadRef,
    }

    impl Fixture {
        fn new() -> Self {
            let ids = ObjectIdRegistry::new();
            let task_id =
                carrick_personality_linux::identity::task_id_from_linux_pid(100).expect("task ID");
            let key = TaskKey {
                id: task_id,
                serial: ids.task_serial().expect("task serial"),
            };
            let mm = Arc::new(Mm::new_reference(ids.mm_id().expect("mm ID")));
            let sighand = Arc::new(Sighand::new(ids.sighand_id().expect("sighand ID")));
            let shared = Arc::new(crate::kernel::objects::TaskShared::new(mm, sighand));
            let resources = Arc::new(ThreadResources::new(
                Arc::new(FileTable::new(ids.file_table_id().expect("files ID"))),
                Arc::new(FsContext::new(ids.fs_context_id().expect("fs ID"))),
                Arc::new(Credentials::root(
                    ids.credentials_id().expect("credentials ID"),
                )),
            ));
            let container = Arc::new(Container::new(LaunchContext::unmanaged(RunId::new(
                "objects-fixture",
            ))));
            let task = Arc::new(Task::new(
                key,
                None,
                TaskIdentity::led_by(task_id),
                shared,
                resources.credentials(),
                container,
                ChildExitSignal::SIGCHLD,
            ));
            let leader = task
                .attach_thread(
                    ThreadKey {
                        tid: LinuxTid::for_task_leader(task_id),
                        serial: ids.thread_serial().expect("thread serial"),
                    },
                    ThreadId::synthetic_for_tests(100),
                    resources,
                    carrick_hal::CpuAffinity::all(
                        crate::kernel::scheduler::default_guest_cpu_count(),
                    ),
                )
                .expect("leader thread");
            Self {
                _ids: ids,
                _task: task,
                leader,
            }
        }
    }

    #[test]
    fn stale_crash_participation_release_cannot_clear_a_successor() {
        let fixture = Fixture::new();
        let first = Arc::clone(&fixture.leader)
            .enter_crash_safe_point_participation()
            .expect("first participation");
        let first_id = first.id_for_test();

        fixture.leader.revoke_crash_safe_point_participation();
        let second = Arc::clone(&fixture.leader)
            .enter_crash_safe_point_participation()
            .expect("successor participation");

        assert_eq!(
            fixture
                .leader
                .release_crash_safe_point_participation(first_id),
            CrashSafePointRelease::Superseded
        );
        assert!(fixture.leader.is_crash_safe_point_participant());

        std::mem::forget(first);
        drop(second);
        assert!(!fixture.leader.is_crash_safe_point_participant());
    }

    #[test]
    fn thread_invalidate_execution_for_exec_exhausted_generation() {
        let fixture = Fixture::new();
        {
            let mut exec = fixture.leader.execution.lock();
            exec.state = ThreadExecutionState::Runnable {
                generation: ExecutionGeneration::from_raw(u64::MAX),
            };
        }
        let res = fixture.leader.invalidate_execution_for_exec();
        assert_eq!(res, Err(ThreadExecutionError::GenerationExhausted));
    }

    #[test]
    fn thread_fail_unsettled_execution_lease_exhausted_generation() {
        let fixture = Fixture::new();
        let executor = ExecutorId::synthetic_for_tests(77);
        let generation = ExecutionGeneration::from_raw(u64::MAX);
        {
            let mut exec = fixture.leader.execution.lock();
            exec.state = ThreadExecutionState::Running {
                generation,
                executor,
                executor_epoch: 1,
                wake_pending: false,
            };
        }
        let lease = ThreadExecutionLease {
            owner: Arc::downgrade(&fixture.leader),
            owner_key: fixture.leader.key(),
            generation,
            executor,
            executor_epoch: 1,
            task_state: None,
            blocked_continuation: None,
            settled: true,
        };
        let res = fixture.leader.fail_unsettled_execution_lease(&lease);
        assert_eq!(res, Err(ThreadExecutionError::GenerationExhausted));
    }

    fn aarch64_test_task_state() -> carrick_hal::threaded::Aarch64TaskCpuStateV1 {
        carrick_hal::threaded::Aarch64TaskCpuStateV1 {
            gprs: std::array::from_fn(|index| index as u64 + 1),
            pc: 0x1000,
            pstate: 0x2000,
            trap_pc: 0x2100,
            trap_pstate: 0x2200,
            sp_el0: 0x3000,
            elr_el1: 0x3100,
            spsr_el1: 0x3200,
            ttbr0: 0x4000,
            ttbr1: 0x5000,
            tcr: 0x6000,
            sctlr_el1: 0x6100,
            mair_el1: 0x6200,
            vbar_el1: 0x6300,
            cpacr_el1: 0x6400,
            cntkctl_el1: 0x6500,
            tpidr_el1: 0x6600,
            actlr_el1: 0x7000,
            tpidr_el0: 0x8000,
            tpidrro_el0: 0x9000,
            contextidr_el1: 0xa000,
            vregs: [0; 32],
            fpsr: 0,
            fpcr: 0,
            pending_resume_pc: None,
            last_syscall_nr: None,
            last_syscall_orig_x0: 0,
            last_fault_esr: 0,
            last_exit_class: 0,
            is_forked_child: false,
            syscall_continuation: None,
            mm_generation: 1,
            asid_generation: 1,
        }
    }

    #[test]
    fn thread_exit_predecessor_for_exec_mints_linear_authority() {
        let fixture = Fixture::new();
        let executor = ExecutorId::synthetic_for_tests(88);
        let mm = fixture._task.shared().mm().id();
        let mut cpu = aarch64_test_task_state();
        cpu.mm_generation = mm.raw();
        cpu.asid_generation = 1;
        fixture
            .leader
            .publish_initial_task_state(super::MigratableTaskState {
                cpu: carrick_hal::threaded::GuestCpuState::from_aarch64_v1(cpu),
                mm,
                asid_generation: 1,
            })
            .unwrap();
        let lease = fixture.leader.claim_runnable(executor).unwrap();
        let generation = lease.generation();
        let key = lease.thread_key();
        let epoch = lease.executor_epoch();

        let authority = fixture
            .leader
            .exit_predecessor_for_exec(lease)
            .expect("mint authority");
        assert_eq!(authority.thread_key(), key);
        assert_eq!(authority.generation(), generation);
        assert_eq!(authority.executor(), executor);
        assert_eq!(authority.executor_epoch(), epoch);
        assert!(matches!(
            fixture.leader.execution_state(),
            ThreadExecutionState::Exited { .. }
        ));
    }
}
