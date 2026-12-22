#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! HVPatch kernel execution and task binding.

use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use carrick_aarch64::persistent::Aarch64ExecutorFactory as _;
use carrick_fatal::carrick_fatal;
use parking_lot::Mutex;

use carrick_hal::{PlatformFutex, ThreadedEngine, VcpuRegistry};

use crate::thread::{FutexTable, ThreadId, ThreadRegistry};
use crate::trap::TrapError;
use carrick_kernel::dispatch::DispatchOutcome;
use carrick_kernel::run_result::RuntimeError;

use super::exec::*;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use super::lifecycle::*;
use super::outcome::*;
use super::terminal::*;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use super::threads::{PersistentProcessMemberPublication, enroll_persistent_process_member};
use super::threads::{VcpuThreadRegistry, publish_unexpected_executor_failure_retirement};
use super::wait_wake::*;
use super::*;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::fmt::Debug)]
struct TerminalNativeWaitWake;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_vmm_hvf::metadata_grant::NativeWaitChannelWake for TerminalNativeWaitWake {
    fn complete_physical_release(&self, handle: carrick_el1_abi::El1MmHandle) -> bool {
        carrick_kernel::el1_zone::publish_owner_physical_release(handle, |zone, effects| {
            self.complete_mm_wake(zone, effects)
        })
    }
    fn complete_mm_wake(
        &self,
        zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ) {
        carrick_sched_core::LockWait::complete_object_wake(
            &carrick_kernel::el1_zone::HostLockWait,
            zone,
            effects,
        );
    }
    fn wake(&self, mm: carrick_el1_abi::EntryMmKey, address: std::num::NonZeroU64) -> Option<u32> {
        carrick_kernel::el1_zone::wake_exit_wait_channel(mm, address)
    }
}

/// Exact execution authority is task-local in the compatibility loop and is
/// lent by the Task 4 worker in the persistent loop. Both modes expose the
/// same narrow slot API so exec/continuation helpers cannot accidentally grow
/// a second scheduler-specific implementation.
pub(crate) enum ExecutionLeaseCell {
    Owned(Mutex<super::executor::ExecutionLeaseAuthoritySlot>),
    Injected(Arc<InjectedExecutionLeaseSlot>),
}

pub(crate) struct InjectedExecutionLeaseSlot {
    slot: std::sync::atomic::AtomicPtr<super::executor::ExecutionLeaseAuthoritySlot>,
}

impl InjectedExecutionLeaseSlot {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            slot: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
        })
    }

    pub(crate) fn install(
        self: &Arc<Self>,
        slot: *mut super::executor::ExecutionLeaseAuthoritySlot,
    ) -> InjectedExecutionLeasePublication<'_> {
        if self
            .slot
            .compare_exchange(
                std::ptr::null_mut(),
                slot,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            carrick_fatal!(
                "vcpu_loop::runtime_context",
                "Duplicate installation of thread-local VcpuRuntimeContext"
            );
        }
        InjectedExecutionLeasePublication { owner: self }
    }
}

pub(crate) struct InjectedExecutionLeasePublication<'a> {
    owner: &'a Arc<InjectedExecutionLeaseSlot>,
}

impl Drop for InjectedExecutionLeasePublication<'_> {
    fn drop(&mut self) {
        let previous = self
            .owner
            .slot
            .swap(std::ptr::null_mut(), std::sync::atomic::Ordering::AcqRel);
        if previous.is_null() {
            carrick_fatal!(
                "vcpu_loop::runtime_context",
                "Thread-local VcpuRuntimeContext missing on teardown"
            );
        }
    }
}

pub(crate) enum ExecutionLeaseGuard<'a> {
    Owned(parking_lot::MutexGuard<'a, super::executor::ExecutionLeaseAuthoritySlot>),
    Injected(&'a mut super::executor::ExecutionLeaseAuthoritySlot),
}

impl std::ops::Deref for ExecutionLeaseGuard<'_> {
    type Target = super::executor::ExecutionLeaseAuthoritySlot;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(slot) => slot,
            Self::Injected(slot) => slot,
        }
    }
}

impl std::ops::DerefMut for ExecutionLeaseGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(slot) => slot,
            Self::Injected(slot) => slot,
        }
    }
}

impl ExecutionLeaseCell {
    pub(crate) fn owned() -> Self {
        Self::Owned(Mutex::new(
            super::executor::ExecutionLeaseAuthoritySlot::default(),
        ))
    }

    pub(crate) fn injected() -> (Self, Arc<InjectedExecutionLeaseSlot>) {
        let slot = InjectedExecutionLeaseSlot::new();
        (Self::Injected(Arc::clone(&slot)), slot)
    }

    pub(crate) fn lock(&self) -> ExecutionLeaseGuard<'_> {
        match self {
            Self::Owned(slot) => ExecutionLeaseGuard::Owned(slot.lock()),
            Self::Injected(slot) => {
                let pointer = slot.slot.load(std::sync::atomic::Ordering::Acquire);
                if pointer.is_null() {
                    carrick_fatal!(
                        "vcpu_loop::runtime_context",
                        "Thread-local VcpuRuntimeContext missing when entering direct dispatch lock"
                    );
                }
                // SAFETY: the persistent worker installs the unique mutable
                // lease slot for the duration of this poll and clears it before
                // returning the physical engine. A logical job is polled by at
                // most one worker at a time under HvpatchTaskQuantum's mutex.
                ExecutionLeaseGuard::Injected(unsafe { &mut *pointer })
            }
        }
    }
}

pub(crate) enum HvpatchBlockInput {
    Dispatch(DispatchOutcome),
    Vfork {
        child: carrick_kernel::kernel::TaskKey,
        wait: carrick_kernel::kernel::VforkParentWait,
        activation: executor::PreparedVforkChildActivation,
    },
}

pub(crate) enum HvpatchContinuationInput {
    Dispatch(DispatchOutcome),
    Vfork {
        child: carrick_kernel::kernel::TaskKey,
        wait: carrick_kernel::kernel::VforkParentWait,
    },
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) struct DeferredResumeBlocked {
    frame: carrick_hal::RawSyscall,
    vfork_child_pid: Option<i32>,
    original_blocked_reason: Option<carrick_kernel::kernel::objects::BlockedReason>,
}

impl DeferredResumeBlocked {
    pub(super) fn capture(
        phase: &HvpatchProductionPhase,
        original_blocked_reason: Option<carrick_kernel::kernel::objects::BlockedReason>,
    ) -> Option<Self> {
        match phase {
            HvpatchProductionPhase::ResumeBlocked {
                frame,
                vfork_child_pid,
            } => Some(Self {
                frame: *frame,
                vfork_child_pid: *vfork_child_pid,
                original_blocked_reason,
            }),
            _ => None,
        }
    }

    pub(super) fn restore(self, phase: &mut HvpatchProductionPhase) {
        *phase = HvpatchProductionPhase::ResumeBlocked {
            frame: self.frame,
            vfork_child_pid: self.vfork_child_pid,
        };
    }
}

pub(super) enum OwnerSupplyWait {
    Owner(carrick_el1_abi::PortalOwnerWait),
    Physical(carrick_guest_mem::OwnedMemoryWait),
}

/// The syscall operation to resume after an owner-memory dependency.
/// A retained transfer cannot fall through to numeric syscall redispatch.
pub(super) enum OwnedSyscallResume {
    Output(Box<carrick_kernel::kernel::continuation::output::RetainedOutputCompletion>),
    CopyoutRedispatch,
    Ipc(carrick_kernel::kernel::continuation::ipc::RetainedIpcOperation),
    /// A host IPC operation retained across another party's held IPC lock
    /// (#1845); its record waits on that lock's release, not on a portal.
    IpcLock(Box<carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation>),
    Io(OwnedIoResume),
    Sleep(Box<carrick_kernel::dispatch::OwnedSleepCopyIn>),
}

pub(super) enum OwnedIoResume {
    PreparedWrite(Box<carrick_kernel::dispatch::OwnedWriteCopyIn>),
    PipeRead(Box<carrick_kernel::dispatch::SuspendedPipeRead>),
}

impl OwnedSyscallResume {
    pub(super) fn from_suspended_owner(
        operation: carrick_kernel::dispatch::SuspendedOwnerOperation,
    ) -> Self {
        match operation {
            carrick_kernel::dispatch::SuspendedOwnerOperation::Output(pending) => {
                Self::Output(pending)
            }
            carrick_kernel::dispatch::SuspendedOwnerOperation::PreparedWrite(pending) => {
                Self::Io(OwnedIoResume::PreparedWrite(pending))
            }
            carrick_kernel::dispatch::SuspendedOwnerOperation::PipeRead(pending) => {
                Self::Io(OwnedIoResume::PipeRead(pending))
            }
            carrick_kernel::dispatch::SuspendedOwnerOperation::Sleep(pending) => {
                Self::Sleep(pending)
            }
        }
    }
}

#[cfg(test)]
pub(super) use super::owner_wait::owner_copyin_route;

/// One owner of the physical wait, its subscriptions and retained syscall.
/// Enrollment and scheduler resumption settle through the same killable gate.
pub(super) struct OwnerPhysicalResume {
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    frame: carrick_hal::RawSyscall,
    wait: super::owner_wait::OwnerWait<super::zone::OwnerPhysicalDependency, OwnedSyscallResume>,
}

impl OwnerPhysicalResume {
    pub(super) fn new(
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
        frame: carrick_hal::RawSyscall,
        wait: super::owner_wait::OwnerWait<
            super::zone::OwnerPhysicalDependency,
            OwnedSyscallResume,
        >,
    ) -> Self {
        Self {
            origin,
            frame,
            wait,
        }
    }
}

pub(super) enum HvpatchProductionPhase {
    Resident,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    BootstrapProcessChild(ProcessChildBootstrap),
    BootstrapThreadChild,
    ResumeForkQuiesce {
        _subscription: carrick_thread::fork_quiesce::QuiesceSubscription,
    },
    ResumeJobControlStop {
        _subscription: carrick_kernel::kernel::objects::TaskWakeSubscription,
    },
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    RetryProcessFork {
        frame: Option<carrick_hal::RawSyscall>,
        request: quiesce::ForkRequest,
        coordinator: Option<quiesce::ProcessForkCoordinator>,
        external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
        deferred_resume_blocked: Option<DeferredResumeBlocked>,
        _subscription: quiesce::ProcessForkRetrySubscription,
    },
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    RetryCloneThread {
        frame: carrick_hal::RawSyscall,
        request: HvpatchCloneThreadRequest,
        prepared: Option<carrick_kernel::kernel::PreparedThreadClone>,
        _subscription: CloneRetrySubscription,
    },
    /// A guest thread exit found the kernel task reservation held
    /// (`ProcessThreadExit::Busy`). The job parked with a
    /// reservation-change subscription (stored on the runtime state) and
    /// re-runs the exit with this code on resume. The executor stays free
    /// to service peer commands in between — blocking it in the exit wait
    /// deadlocked against an exec survivor's ASID-ack collection.
    RetryThreadExit {
        code: i32,
    },
    ResumeBlocked {
        frame: carrick_hal::RawSyscall,
        vfork_child_pid: Option<i32>,
    },
    /// Parked in the in-guest zone (EL1 plan 1b); loaded from its zone record
    /// once the host owns it again ([`super::zone`]).
    ResumeZone,
    /// A host user-copy was enrolled on its EL1 owner cause. The saved
    /// syscall still owns completion; a wake re-enters its exact dispatch.
    ResumeOwnerZone {
        frame: carrick_hal::RawSyscall,
        resume: OwnedSyscallResume,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
    ResumeFaultOwner {
        wait: carrick_el1_abi::PortalOwnerWait,
    },
    ResumeRetainedOwner {
        action: Box<RetainedMemoryAction>,
    },
    /// A retained action's memory wait, enrolled at the next poll where the
    /// quantum's control is available (the terminal path that produced it
    /// has none).
    EnrollRetainedMemory {
        action: Box<RetainedMemoryAction>,
        wait: carrick_guest_mem::MemoryPrepareError,
    },
    RetainedMemoryRetry {
        action: Box<RetainedMemoryAction>,
    },
    ResumeRetainedPhysical {
        action: Box<RetainedMemoryAction>,
        wait: carrick_guest_mem::OwnedMemoryWait,
        _subscription: Box<dyn std::fmt::Debug + Send + Sync>,
    },
    /// A retained physical writer owns this dependency. Its subscription
    /// remains live while the job, not a pool worker, is blocked.
    ResumeOwnerPhysical(OwnerPhysicalResume),
    /// The exact unpublished physical grant must settle before EL0 can
    /// reselect this fault. No syscall completion belongs to this wait.
    ResumeFaultPhysical {
        wait: carrick_guest_mem::OwnedMemoryWait,
        _subscription: Box<dyn std::fmt::Debug + Send + Sync>,
    },
    ExecSiblingDrain {
        context: carrick_kernel::kernel::KernelContext,
        owner: Box<exec::PreparedExecveDrain>,
    },
    TerminalProcessDrain {
        terminal: PersistentTerminal,
        context: carrick_kernel::kernel::KernelContext,
        drain: continuation::ProcessDrain,
    },
    TerminalClaimRetry {
        terminal: PersistentTerminal,
        context: carrick_kernel::kernel::KernelContext,
        _subscription: Option<CloneAdmissionChangeSubscription>,
    },
    TerminalRetireRetry {
        terminal: PersistentTerminal,
        context: carrick_kernel::kernel::KernelContext,
        _subscription: TerminalRetireSubscription,
    },
    Complete,
}

pub(super) enum RetainedMemoryAction {
    /// The process-terminal owner's core capture, waiting on another
    /// holder's dependency. The terminal claim is already won and armed; a
    /// rerun captures afresh and continues the terminal as its owner.
    CoreCapture {
        context: carrick_kernel::kernel::KernelContext,
        terminal: PersistentTerminal,
    },
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    ChildTid {
        context: carrick_kernel::kernel::KernelContext,
        address: carrick_guest_mem::GuestVa,
        tid: i32,
    },
    ThreadExit {
        code: i32,
    },
    ExecDrain {
        context: carrick_kernel::kernel::KernelContext,
        owner: Box<exec::PreparedExecveDrain>,
    },
    ProcessFinish {
        context: carrick_kernel::kernel::KernelContext,
        terminal: PersistentTerminal,
    },
}

impl RetainedMemoryAction {
    fn is_drain_owner(&self) -> bool {
        matches!(
            self,
            Self::ExecDrain { .. } | Self::ProcessFinish { .. } | Self::CoreCapture { .. }
        )
    }
}

/// What a parked process terminal waits on before retrying its retirement.
pub(crate) enum TerminalRetireSubscription {
    /// A sibling's exec reservation owns this process's MM generation; the
    /// exit's owner-set edit is admitted once it settles.
    ExecSettlement {
        _subscription: crate::hvpatch::ExecSettlementSubscription,
    },
}

pub(super) fn registration_wake_uses_control(
    phase: &HvpatchProductionPhase,
    pending_control_quantum: bool,
) -> bool {
    if pending_control_quantum {
        return true;
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        matches!(
            phase,
            HvpatchProductionPhase::RetryProcessFork {
                external_exec: Some(_),
                ..
            }
        )
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = phase;
        false
    }
}

pub(crate) fn registration_wake_callback(
    scheduler: Arc<carrick_kernel::kernel::Scheduler>,
    thread: carrick_kernel::kernel::ThreadKey,
    use_control: bool,
) -> Arc<dyn Fn() + Send + Sync + 'static> {
    Arc::new(move || {
        let _ = if use_control {
            scheduler.wake_control(thread)
        } else {
            scheduler.wake(thread)
        };
    })
}

impl HvpatchProductionPhase {
    /// Process-terminal and exec-drain owners only. Member thread exits
    /// (`RetainedMemoryAction::ThreadExit` and `Self::RetryThreadExit`) stay
    /// false so a peer's process or exec drain can overtake and settle them as
    /// losing members without triggering the terminal-owner `carrick_fatal!`.
    pub(super) fn is_terminal_transition(&self) -> bool {
        if let Self::ResumeRetainedOwner { action }
        | Self::EnrollRetainedMemory { action, .. }
        | Self::ResumeRetainedPhysical { action, .. }
        | Self::RetainedMemoryRetry { action } = self
        {
            return action.is_drain_owner();
        }
        matches!(
            self,
            Self::ExecSiblingDrain { .. }
                | Self::TerminalProcessDrain { .. }
                | Self::TerminalClaimRetry { .. }
                | Self::TerminalRetireRetry { .. }
        )
    }

    /// These suspensions perform host termination work only. EL1 may have
    /// vacated the process translations already, so they cannot keep lazy
    /// hardware residency. Exec drains retain their separate successor path.
    /// Unlike `is_terminal_transition`, this includes member exit retries:
    /// their CPU image needs process roots even though a peer may own the drain.
    fn needs_terminal_cpu_save(&self) -> bool {
        match self {
            Self::TerminalProcessDrain { .. }
            | Self::TerminalClaimRetry { .. }
            | Self::TerminalRetireRetry { .. }
            | Self::RetryThreadExit { .. } => true,
            Self::ResumeRetainedOwner { action }
            | Self::EnrollRetainedMemory { action, .. }
            | Self::ResumeRetainedPhysical { action, .. }
            | Self::RetainedMemoryRetry { action } => matches!(
                action.as_ref(),
                RetainedMemoryAction::ProcessFinish { .. }
                    | RetainedMemoryAction::CoreCapture { .. }
                    | RetainedMemoryAction::ThreadExit { .. }
            ),
            _ => false,
        }
    }

    /// Stable ordinal for the `hvpatch-thread-terminal` probe's `detail`
    /// (reason `ExternallySettledWithoutResult`): which phase a job was
    /// parked in when the executor settled its terminal for it.
    const fn probe_ordinal(&self) -> i32 {
        match self {
            Self::Resident => 0,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::BootstrapProcessChild { .. } => 1,
            Self::ResumeForkQuiesce { .. } => 2,
            Self::ResumeJobControlStop { .. } => 3,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::RetryProcessFork { .. } => 4,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::RetryCloneThread { .. } => 5,
            Self::RetryThreadExit { .. } => 6,
            Self::ResumeBlocked { .. } => 7,
            Self::ExecSiblingDrain { .. } => 8,
            Self::TerminalProcessDrain { .. } => 9,
            Self::TerminalClaimRetry { .. } => 10,
            Self::TerminalRetireRetry { .. } => 11,
            Self::Complete => 12,
            Self::BootstrapThreadChild => 13,
            Self::ResumeZone | Self::ResumeOwnerZone { .. } => 14,
            Self::ResumeOwnerPhysical(_) => 18,
            Self::ResumeRetainedOwner { .. } => 19,
            Self::ResumeRetainedPhysical { .. } => 20,
            Self::RetainedMemoryRetry { .. } => 21,
            Self::ResumeFaultPhysical { .. } => 22,
            Self::ResumeFaultOwner { .. } => 23,
            Self::EnrollRetainedMemory { .. } => 24,
        }
    }
}

#[cfg(test)]
#[test]
pub(crate) fn bootstrap_thread_child_probe_ordinal_is_append_only() {
    assert_eq!(
        HvpatchProductionPhase::BootstrapThreadChild.probe_ordinal(),
        13
    );
}

pub(crate) enum PersistentTerminal {
    Outcome {
        outcome: VcpuLoopOutcome,
        prepared_core: Option<Box<PreparedCorePublication>>,
    },
    Error(RuntimeError),
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum PersistentTerminalRuntimeState {
    Resident,
    Withdrawn,
}

impl PersistentTerminal {
    pub(crate) fn from_outcome(outcome: VcpuLoopOutcome) -> Self {
        Self::Outcome {
            outcome,
            prepared_core: None,
        }
    }

    fn into_result(self) -> Result<VcpuLoopOutcome, RuntimeError> {
        match self {
            Self::Outcome { outcome, .. } => Ok(outcome),
            Self::Error(error) => Err(error),
        }
    }
}

pub(crate) struct ProductionHvpatchLoopJob<E: ThreadedEngine> {
    pub(super) kernel: Kernel,
    pub(super) state: ThreadRuntimeState<E>,
    pub(super) phase: HvpatchProductionPhase,
    pub(super) registration_wait: Option<carrick_hal::VcpuLeaseChangeSubscription>,
    pub(super) slot_wait: Option<carrick_kernel::kernel::SlotVacancySubscription>,
    pub(super) terminal_settlement: HvpatchExternalTerminalSettlement,
    pub(super) terminal_result: Option<Result<VcpuLoopOutcome, RuntimeError>>,
    pub(super) completion: continuation::LogicalJobCompletion,
    pub(super) traps: usize,
    pub(super) budget_floor: usize,
    pub(super) seen_signal_progress: u64,
    pub(super) last_signal_progress: Instant,
    pub(super) terminal_runtime: PersistentTerminalRuntimeState,
    pub(super) pending_terminal_retirement: Option<crate::hvpatch::PendingAddressSpaceRetirement>,
    pub(super) pending_terminal_inventory: Option<(
        Arc<carrick_kernel::kernel::Kernel>,
        carrick_kernel::kernel::MmId,
    )>,
    pub(super) external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
}

pub(crate) trait ProductionHvpatchLoopPoll: Send {
    fn pt_quiesce(&self) -> Arc<crate::fork_quiesce::PtQuiesce>;
    fn fork_quiesce(&self) -> Arc<crate::fork_quiesce::ForkQuiesce>;

    fn poll(
        &mut self,
        engine: &mut dyn std::any::Any,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit;

    fn after_terminal_settlement(&mut self);

    /// The executor unloaded this task from its vCPU.
    fn end_residency(&mut self);

    /// The scheduler settled this thread against a target the kernel graph
    /// says is TERMINAL: no successor exists, so nothing will run this job
    /// again and no other publisher is left for it.
    fn after_reaped_settlement(&mut self);

    fn after_executor_failure_settlement(
        &mut self,
        detail: String,
    ) -> continuation::ExecutorFailureSettlement;

    fn take_address_space_retirement(
        &mut self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement>;

    fn apply_detached_address_space_retirement(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError>;

    /// The same publication, returning the authenticated receipt a published
    /// `HvpatchTaskMmAuthority` needs to leave its `Active` phase.
    fn apply_detached_address_space_retirement_with_receipt(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>;
}

impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopJob<E>
where
    E::SiblingSpec: 'static,
{
    fn external_exec_failure(&mut self, engine: &mut E, code: i32) -> executor::ExecutorExit {
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during external exec failure transition"))
            .retain_exact();
        let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
            &self.kernel,
            code,
            None,
            self.traps,
            false,
        )));
        self.begin_persistent_process_terminal(
            engine,
            PersistentTerminal::from_outcome(outcome),
            context,
        )
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) fn start_external_exec(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let request = self
            .external_exec
            .as_mut()
            .ok_or_else(|| {
                RuntimeError::Configuration("external exec work disappeared".to_owned())
            })?
            .take_request()
            .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "external exec lost exact child Kernel context".to_owned(),
                )
            })?
            .retain_exact();
        let user = request.user.map(|user| {
            let supplementary = user
                .supplementary_gids
                .into_iter()
                .map(carrick_abi::NsGid::new)
                .collect();
            (
                carrick_abi::NsUid::new(user.uid),
                carrick_abi::NsGid::new(user.gid),
                supplementary,
            )
        });
        let context = match self.kernel.dispatcher.configure_logical_exec_context(
            &context,
            request.workdir.as_deref(),
            user,
        ) {
            Ok(context) => context,
            Err(_) => {
                self.state.finish_internal_control_exec()?;
                return Ok(self.external_exec_failure(engine, 126));
            }
        };
        let kernel = Arc::clone(&self.kernel);
        let setup = kernel.dispatcher.with_kernel_resources(&context, || {
            let requested_path = request.argv[0].clone();
            let argv = request.argv.into_iter().map(String::into_bytes).collect();
            let mut env = self.kernel.dispatcher.current_exec_env();
            for variable in request.env {
                let prefix = format!("{}=", variable.key).into_bytes();
                env.retain(|entry| !entry.starts_with(&prefix));
                let mut entry = prefix;
                entry.extend_from_slice(variable.value.as_bytes());
                env.push(entry);
            }
            let path = if requested_path.contains('/') {
                Ok(requested_path)
            } else {
                let search = env
                    .iter()
                    .rev()
                    .find_map(|entry| entry.strip_prefix(b"PATH="))
                    .and_then(|value| std::str::from_utf8(value).ok())
                    .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
                self.kernel
                    .dispatcher
                    .resolve_execvp_path(&requested_path, search)
            };
            path.map(|path| (path, argv, env))
        });
        let (path, argv, env) = match setup {
            Ok(setup) => setup,
            Err(errno) => {
                let exit_code = if errno == crate::linux_abi::LINUX_ENOENT {
                    127
                } else {
                    126
                };
                self.state.finish_internal_control_exec()?;
                return Ok(self.external_exec_failure(engine, exit_code));
            }
        };
        match self.state.prepare_execve(
            &self.kernel,
            &context,
            engine,
            path,
            argv,
            env,
            ExecCompletionOrigin::InternalControl,
        )? {
            exec::ExecvePreparation::Complete(Some(outcome)) => {
                self.state.finish_internal_control_exec()?;
                Ok(self.enter_terminal_with_outcome(engine, outcome))
            }
            exec::ExecvePreparation::Complete(None) => Ok(self.external_exec_failure(engine, 126)),
            exec::ExecvePreparation::TerminalFailure(failure) => {
                Err(ProductionHvpatchPollError::from_exec_failure(failure))
            }
            exec::ExecvePreparation::Prepared(prepared) => {
                let prepared = *prepared;
                let owner = match self.state.begin_prepared_execve_drain(
                    &self.kernel,
                    self.completion.id(),
                    prepared,
                ) {
                    Ok(owner) => owner,
                    Err(failure) => {
                        return Err(ProductionHvpatchPollError::from_exec_failure(failure));
                    }
                };
                if owner.is_ready() {
                    self.drive_retained_memory(
                        engine,
                        control,
                        RetainedMemoryAction::ExecDrain {
                            context,
                            owner: Box::new(owner),
                        },
                    )
                } else {
                    self.phase = HvpatchProductionPhase::ExecSiblingDrain {
                        context,
                        owner: Box::new(owner),
                    };
                    Ok(self.suspend(
                        HvpatchLoopSuspension::ExecSiblingDrain,
                        executor::ExecutorExit::Blocked(
                            carrick_kernel::kernel::objects::BlockedReason::ChildState,
                        ),
                    ))
                }
            }
        }
    }

    fn take_terminal_inventory_authority(
        &mut self,
    ) -> Result<
        (
            Arc<carrick_kernel::kernel::Kernel>,
            carrick_kernel::kernel::MmId,
        ),
        TrapError,
    > {
        self.pending_terminal_inventory.take().ok_or_else(|| {
            TrapError::Hypervisor(
                "detached terminal cleanup lost its exact Kernel/MM authority".to_owned(),
            )
        })
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn control_quantum(
        &self,
    ) -> Result<Option<carrick_kernel::kernel::objects::SchedulerControlQuantum>, RuntimeError>
    {
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "carrier logical exec lost exact root Kernel context".to_owned(),
            )
        })?;
        let thread = context.thread();
        thread
            .scheduler_control_quantum(thread.key())
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "inspect carrier logical exec control quantum: {error}"
                ))
            })
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn finish_control_quantum(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        deferred_resume_blocked: Option<DeferredResumeBlocked>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "carrier logical exec lost exact root Kernel context".to_owned(),
            )
        })?;
        let thread = context.thread();
        let quantum = thread
            .finish_scheduler_control_quantum(thread.key())
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "finish carrier logical exec control quantum: {error}"
                ))
            })?;
        // Clear-then-recheck closes coalesced admission races. Every request
        // queued before the clear remains visible here. A request queued after
        // this check observes no marker, so its waker creates a fresh control
        // edge. If the next request is already visible, restore the displaced
        // continuation token and service it in this same owner quantum.
        if let Some(work) = self.kernel.try_take_control_exec() {
            thread
                .restore_scheduler_control_quantum(thread.key(), quantum)
                .map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "continue carrier logical exec control quantum: {error}"
                    ))
                })?;
            return self.begin_control_exec_fork(engine, control, work, deferred_resume_blocked);
        }
        let Some(deferred) = deferred_resume_blocked else {
            if quantum.blocked_reason.is_some() {
                return Err(RuntimeError::Configuration(
                    "carrier logical exec lost its deferred blocked continuation".to_owned(),
                )
                .into());
            }
            return Ok(executor::ExecutorExit::Syscall);
        };
        if quantum.blocked_reason != deferred.original_blocked_reason {
            return Err(RuntimeError::Configuration(
                "carrier logical exec changed the deferred blocked reason".to_owned(),
            )
            .into());
        }
        let continuation_ready = control
            .execution_lease_mut()
            .map_err(RuntimeError::Trap)?
            .blocked_continuation()
            .is_some_and(|continuation| continuation.ready_event().is_ok());
        let original_blocked_reason = deferred.original_blocked_reason;
        deferred.restore(&mut self.phase);
        match (original_blocked_reason, continuation_ready) {
            // A real producer won while the control quantum was runnable. Let
            // ResumeBlocked consume that exact event in this same lease.
            (_, true) | (None, _) => Ok(executor::ExecutorExit::Syscall),
            (Some(reason), false) => Ok(self.suspend(
                HvpatchLoopSuspension::BlockedContinuation,
                executor::ExecutorExit::Blocked(reason),
            )),
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn begin_control_exec_fork(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        work: carrick_kernel::kernel::control::ExecWork,
        deferred_resume_blocked: Option<DeferredResumeBlocked>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "carrier logical exec lost exact root Kernel context".to_owned(),
                )
            })?
            .retain_exact();
        let prepared = self.state.prepare_in_process_fork(
            &self.kernel,
            &context,
            engine,
            control,
            &mut ProductionHvpatchProcessBackendOps,
            quiesce::ProcessForkAttempt {
                request: quiesce::ForkRequest {
                    flags: 0,
                    pidfd_out: None,
                    clone_parent: false,
                    parent_tid_addr: None,
                    child_tid_addr: None,
                    exit_signal: 0,
                    child_stack: 0,
                    vfork: None,
                },
                coordinator: None,
                external_exec: Some(work),
            },
        )?;
        self.complete_persistent_process_fork(
            engine,
            control,
            None,
            deferred_resume_blocked,
            prepared,
        )
    }

    #[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
    pub(super) fn complete_persistent_process_fork(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: Option<carrick_hal::RawSyscall>,
        deferred_resume_blocked: Option<DeferredResumeBlocked>,
        prepared: quiesce::PreparedInProcessFork,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        let _ = deferred_resume_blocked;
        match (prepared, frame) {
            (quiesce::PreparedInProcessFork::ParkOnOwner(wait), Some(frame)) => self
                .owner_memory_park(
                    engine,
                    control,
                    frame,
                    wait,
                    OwnedSyscallResume::CopyoutRedispatch,
                ),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            (quiesce::PreparedInProcessFork::ParkOnOwner(_), None) => {
                // External exec has no fork syscall to redispatch. Restore
                // the init's displaced continuation as on a refused exec.
                self.finish_control_quantum(engine, control, deferred_resume_blocked)
            }
            (quiesce::PreparedInProcessFork::Complete(Some(value)), frame) => {
                if frame.is_some() {
                    self.state.complete_returned(engine, &self.kernel, value)?;
                }
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                if frame.is_none() {
                    return self.finish_control_quantum(engine, control, deferred_resume_blocked);
                }
                Ok(executor::ExecutorExit::Syscall)
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            (quiesce::PreparedInProcessFork::Complete(None), _) => {
                if deferred_resume_blocked.is_some() {
                    return Err(RuntimeError::Configuration(
                        "external logical exec retired the blocked init process".to_owned(),
                    )
                    .into());
                }
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during persistent fork completion"))
                    .retain_exact();
                let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
                    &self.kernel,
                    0,
                    None,
                    self.traps,
                    false,
                )));
                Ok(self.begin_persistent_process_terminal(
                    engine,
                    PersistentTerminal::from_outcome(outcome),
                    context,
                ))
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            (quiesce::PreparedInProcessFork::SuspendVfork(suspension), frame) => {
                let frame = frame.ok_or_else(|| {
                    RuntimeError::Configuration(
                        "external logical exec unexpectedly requested vfork suspension".to_owned(),
                    )
                })?;
                let request = suspension.request;
                let child_pid = suspension.child_pid;
                let exit = self.state.persistent_block_exit(
                    &self.kernel,
                    control.execution_lease_mut().map_err(RuntimeError::Trap)?,
                    request,
                    HvpatchBlockInput::Vfork {
                        child: suspension.child,
                        wait: suspension.wait,
                        activation: suspension.activation,
                    },
                )?;
                self.phase = HvpatchProductionPhase::ResumeBlocked {
                    frame,
                    vfork_child_pid: Some(child_pid),
                };
                Ok(self.suspend(HvpatchLoopSuspension::VforkParent, exit))
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            (
                quiesce::PreparedInProcessFork::Retry {
                    request,
                    coordinator,
                    external_exec,
                    _subscription,
                },
                frame,
            ) => {
                self.phase = HvpatchProductionPhase::RetryProcessFork {
                    frame,
                    request,
                    coordinator,
                    external_exec,
                    deferred_resume_blocked,
                    _subscription,
                };
                Ok(self.suspend(
                    HvpatchLoopSuspension::BlockedContinuation,
                    executor::ExecutorExit::Blocked(
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    ),
                ))
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            _ => unreachable!("only the guest owner-wait handback is portable"),
        }
    }

    /// Offer an EL0 abort to the engine's frame-COW resolver. The resolver
    /// may refill the MM's EL1 COW grant chain, which needs room only
    /// settlement makes: settle the MM's completions first and keep EL1
    /// excluded until the resolver returns (#1733).
    fn resolve_el0_frame_cow_fault(
        &mut self,
        engine: &mut E,
        syndrome: u64,
        far: u64,
    ) -> Result<carrick_hal::CowFaultResolution, TrapError> {
        let _settled = self
            .state
            .zone_mm
            .and_then(carrick_kernel::kernel::MmId::from_raw_u64)
            .and_then(signal::exclude_settling_guest_cow);
        engine.resolve_frame_cow_fault(syndrome, far)
    }

    fn finalize_persistent_process_terminal(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        terminal_context: carrick_kernel::kernel::KernelContext,
        mut terminal: PersistentTerminal,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let process = self.kernel.hvpatch_process.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::terminal_settlement",
                "Terminal process missing execution context during terminal finalization"
            )
        });
        let wake_scheduler = || {
            self.kernel
                .hvpatch_runtime
                .as_ref()
                .unwrap_or_else(|| carrick_fatal!("hvpatch::task_backend_lifecycle", "Missing HVPatch runtime reference when constructing the terminal-retire wake callback"))
                .continuation_services(terminal_context.kernel())
                .0
        };
        // Close the process's fds FIRST — before the owner-set hold and the
        // retirement topology lock — matching Linux `exit_files` preceding
        // `exit_notify`, and the fork path's lock order (subsystem
        // authorities, then topology). Closing takes per-description locks;
        // a sibling mid-`read(2)` holds one of those while its copy-in
        // faults a copy-on-write page, which needs the topology lock. Taking
        // the topology lock first and closing fds under it was an ABBA that
        // wedged `ltp-fork07` at its ninth child (`forkreadexitcow`).
        // Idempotent on a `TerminalRetireRetry` re-entry: the table
        // generation is already drained and its close events consumed.
        self.kernel
            .dispatcher
            .retire_hvpatch_process_fds(&terminal_context);
        let prepared_core = match &mut terminal {
            PersistentTerminal::Outcome { prepared_core, .. } => prepared_core.as_deref_mut(),
            _ => None,
        };
        let core_publication = match prepared_core {
            Some(prepared) => prepared
                .publication
                .get_or_insert_with(|| {
                    match self.kernel.dispatcher.publish_core_atomic(
                        &prepared.snapshot,
                        prepared.generation,
                        prepared.payload.clone(),
                    ) {
                        Ok(publ) => {
                            crate::probes::hvpatch_core_lifecycle(
                                4,
                                process.pid(),
                                prepared.fatal_tid,
                                publ.generation,
                                0,
                            );
                            tracing::debug!(
                                path = %publ.path(),
                                bytes = publ.bytes,
                                "published guest core file"
                            );
                            Some(publ)
                        }
                        Err(error) => {
                            tracing::warn!(%error, "publish core atomic");
                            crate::probes::hvpatch_core_lifecycle(
                                6,
                                process.pid(),
                                prepared.fatal_tid,
                                prepared.generation,
                                1,
                            );
                            None
                        }
                    }
                })
                .clone(),
            None => None,
        };
        let prepared_core = match &terminal {
            PersistentTerminal::Outcome { prepared_core, .. } => prepared_core.as_deref(),
            _ => None,
        };
        let core_receipt = core_publication.as_ref().map_or(
            carrick_kernel::dispatch::core_publication::CoreReceipt::UNPUBLISHED,
            carrick_kernel::dispatch::core_publication::CorePublication::receipt,
        );
        let (exit_code, wait_encoding, terminal_publication) = match &terminal {
            PersistentTerminal::Outcome {
                outcome: VcpuLoopOutcome::ProcessExit(run) | VcpuLoopOutcome::TrapLimit(run),
                ..
            } => (
                run.exit_code,
                run.wait_status_encoding(core_receipt),
                Ok((**run).clone()),
            ),
            PersistentTerminal::Error(error) => {
                // The owner's failure would otherwise vanish: its sibling job
                // result is not the launch result. Preserve its cause in the
                // process terminal publication as well as the diagnostic.
                //
                // The guest pid belongs in the line for the same reason: a
                // `cpython-importlib` wedge left one zombie at `127 << 8` and
                // an unattributable error on stderr, so which Linux process
                // carrick killed had to be inferred from the wait status.
                crate::probes::hvpatch_terminal_error(
                    process.pid(),
                    terminal_context.thread().key().tid.raw(),
                    error,
                );
                tracing::error!(
                    guest_pid = process.pid(),
                    %error,
                    "HVPatch terminal owner publishes failure"
                );
                (127, 127 << 8, Err(error.to_string()))
            }
            PersistentTerminal::Outcome {
                outcome: VcpuLoopOutcome::ThreadDone,
                ..
            } => carrick_fatal!(
                "kernel::terminal_settlement",
                "Unexpected terminal settlement disposition encountered during process teardown"
            ),
        };
        // Retiring this process's MM edge is an owner-set edit on its
        // generation. A vfork sibling mid-exec has that generation reserved
        // and its owner set frozen; admit the edit against the reservation
        // here, where a refusal is a parkable wait, rather than at
        // `begin_address_space_retirement` after the kernel exit
        // publication, where it is only an abort. The hold itself is taken
        // before the topology lock and never held across a park.
        let owner_set_edit = loop {
            let settlement = process.mm_resources().exec_settlement_epoch();
            match process
                .mm_resources()
                .hold_owner_set_edit(terminal_context.task().key())
            {
                Ok(hold) => break Some(hold),
                Err(crate::hvpatch::MmResourcesError::UnknownTask(_)) => break None,
                Err(crate::hvpatch::MmResourcesError::ExecReservationConflict(conflict)) => {
                    let scheduler = wake_scheduler();
                    let thread = terminal_context.thread().key();
                    match process.mm_resources().subscribe_exec_settlement(
                        settlement,
                        Arc::new(move |_| {
                            let _ = scheduler.wake(thread);
                        }),
                    ) {
                        crate::hvpatch::ExecSettlementEnrollment::Ready => continue,
                        crate::hvpatch::ExecSettlementEnrollment::Subscribed(subscription) => {
                            tracing::debug!(
                                ?conflict,
                                "process exit deferred behind a sibling's exec reservation"
                            );
                            self.phase = HvpatchProductionPhase::TerminalRetireRetry {
                                terminal,
                                context: terminal_context,
                                _subscription: TerminalRetireSubscription::ExecSettlement {
                                    _subscription: subscription,
                                },
                            };
                            return Ok(self.suspend(
                                HvpatchLoopSuspension::TerminalSiblingDrain,
                                executor::ExecutorExit::Blocked(
                                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                                ),
                            ));
                        }
                    }
                }
                Err(failure) => {
                    tracing::error!(%failure, "admit persistent terminal MM retirement");
                    carrick_fatal!(
                        "hvpatch::mm_reservation",
                        "admit persistent terminal MM retirement failed: {failure}"
                    );
                }
            }
        };
        let terminal_mm = terminal_context.shared().mm().id();
        // The terminal retirement edits no live stage-1 table (see
        // `mm_mutation::terminal_process_transaction`): it takes the
        // transaction depth and, inside, the registry leaf — never a
        // page-table pause, which elected a drain over sibling executors
        // exit_group had already put beyond kicking.
        let mut topology = carrick_kernel::dispatch::mm_mutation::terminal_process_transaction();
        topology.set_identity(process.pid(), terminal_context.task().key().id.raw());
        let owns_final_mm = process
            .owns_final_mm_edge(terminal_context.task().key())
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "classify persistent terminal MM ownership");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "classify persistent terminal MM ownership failed: {failure}"
                );
            });
        let status = carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(wait_encoding);
        let orphan_adopter = self.kernel.dispatcher.hvpatch_orphan_adopter();
        let epoch = terminal_context.kernel().reservation_epoch();
        let graph_exit = match orphan_adopter {
            Some(adopter) => terminal_context
                .kernel()
                .prepare_task_exit_key_with_adopter(
                    terminal_context.task().key(),
                    status,
                    adopter,
                    None,
                ),
            None => terminal_context.kernel().prepare_task_exit_key(
                terminal_context.task().key(),
                status,
                None,
            ),
        };
        let graph_exit = match graph_exit {
            Ok(prepared) => prepared,
            Err(carrick_kernel::kernel::KernelOperationError::TaskBusy(_)) => {
                drop(topology);
                drop(owner_set_edit);
                let action = RetainedMemoryAction::ProcessFinish {
                    context: terminal_context.retain_exact(),
                    terminal,
                };
                return Ok(self.park_thread_exit_retry(
                    &terminal_context,
                    epoch,
                    HvpatchProductionPhase::RetainedMemoryRetry {
                        action: Box::new(action),
                    },
                ));
            }
            Err(error) => {
                return Err(RuntimeError::Configuration(format!(
                    "prepare terminal graph exit: {error}"
                ))
                .into());
            }
        };
        // Retirement removes the task from the live graph; the exit record
        // below takes the identity the exit reserved (#2020).
        let exit_identity = graph_exit.identity();
        let notification_kernel = Arc::clone(&self.kernel);
        let publish_result =
            match self
                .state
                .commit_terminal_child_tid(&self.kernel, engine, || {
                    graph_exit.retire_notifying(move |parent| {
                        notification_kernel.notify_hvpatch_parent_exit(parent)
                    })
                }) {
                Ok(result) => result,
                Err(error) => {
                    // The failed attempt owns no permit and drops graph admission
                    // before parking. Keep only exact clear/terminal custody.
                    drop(topology);
                    drop(owner_set_edit);
                    return self.wait_for_retained_memory(
                        engine,
                        control,
                        RetainedMemoryAction::ProcessFinish {
                            context: terminal_context,
                            terminal,
                        },
                        error,
                    );
                }
            };
        let publish_result = publish_result.and_then(|publication| publication.publish());
        if publish_result.is_ok() {
            if let Some(chain) = self.kernel.dispatcher.observers() {
                let p = carrick_kernel::observe::ProcessInfo::new(&terminal_context);
                chain.on_process_exit(
                    &p,
                    carrick_kernel::observe::ExitStatus::from_wait_status(status),
                );
            }
        }
        if let Err(failure) = publish_result {
            if let Some(publ) = &core_publication {
                let _ = self.kernel.dispatcher.rollback_core_publication(publ);
            }
            if let Some(prepared) = prepared_core {
                crate::probes::hvpatch_core_lifecycle(
                    6,
                    process.pid(),
                    prepared.fatal_tid,
                    prepared.generation,
                    1,
                );
            }
            tracing::error!(%failure, "publish persistent failure Kernel exit");
            carrick_fatal!(
                "kernel::terminal_settlement",
                "publish persistent failure Kernel exit failed: {failure}"
            );
        }
        if owns_final_mm {
            carrick_hal::host_residency::with_host_residency(|table| {
                table.retire_overlapping(terminal_mm.raw(), 0, u64::MAX);
            });
            super::signal::withdraw_guest_descriptor_work(terminal_mm.raw());
            let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
                carrick_observability::probes::HvpatchTopologyOperation::ProcessRetire,
                process.pid(),
                terminal_context.task().key().id.raw(),
            );
            let capacity = carrick_hal::FrameEventCapacity::for_event_count(
                carrick_hal::MAX_FRAME_INVENTORY_EVENTS_PER_BATCH,
            )
            .unwrap_or_else(|_| {
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "Missing sibling execution context during terminal settlement"
                )
            });
            let reservation = terminal_context
                .kernel()
                .reserve_frame_inventory(0, 0, capacity)
                .unwrap_or_else(|failure| {
                    tracing::error!(%failure, "reserve persistent failure inventory");
                    carrick_fatal!(
                        "kernel::terminal_settlement",
                        "reserve persistent failure inventory failed: {failure}"
                    );
                });
            let transaction = reservation.transaction();
            engine
                .begin_retirement_inventory(reservation)
                .unwrap_or_else(|failure| {
                    terminal_context
                        .kernel()
                        .frame_inventory()
                        .abandon(transaction);
                    tracing::error!(%failure, "arm persistent failure inventory");
                    carrick_fatal!(
                        "kernel::container_scope",
                        "arm persistent failure inventory failed: {failure}"
                    );
                });
            drop(registry);
        }
        let process_exit_event =
            process.record_process_exit_begin(exit_code, self.state.this_tid, exit_identity);
        if let Some(work) = self.external_exec.take() {
            let out = self.kernel.dispatcher.stdout();
            let err = self.kernel.dispatcher.stderr();
            let terminating_signal = match &terminal {
                PersistentTerminal::Outcome {
                    outcome: VcpuLoopOutcome::ProcessExit(run) | VcpuLoopOutcome::TrapLimit(run),
                    ..
                } => run.terminating_signal,
                PersistentTerminal::Error(_) => None,
                PersistentTerminal::Outcome {
                    outcome: VcpuLoopOutcome::ThreadDone,
                    ..
                } => None,
            };
            if let Err(error) = work.complete(carrick_kernel::kernel::control::ExecResult {
                exit_code,
                terminating_signal,
                stdout: out,
                stderr: err,
                output_truncated: false,
            }) {
                tracing::error!(%error, "publish logical exec terminal result failed");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "publish logical exec terminal result failed: {error}"
                );
            }
        }
        // The logical process is no longer runnable. Drop its carrier-wide
        // run-state publication now; run-state-only records are reclaimed here,
        // while namespace-owned records retain their zombie metadata until a
        // consuming wait reaps them.
        carrick_kernel::run_state::clear_guest_process(process.pid());
        if let Some(prepared) = prepared_core {
            if core_receipt.core_dumped() {
                crate::probes::hvpatch_core_lifecycle(
                    5,
                    process.pid(),
                    prepared.fatal_tid,
                    prepared.generation,
                    0,
                );
            }
        }
        self.kernel.unregister_hvpatch_runtime_endpoint();
        if owns_final_mm {
            if self
                .pending_terminal_inventory
                .replace((Arc::clone(terminal_context.kernel()), terminal_mm))
                .is_some()
            {
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "Failed to claim persistent process terminal owner role"
                );
            }
        }
        self.pending_terminal_retirement = Some(
            process
                .begin_address_space_retirement(exit_code, self.state.this_tid, process_exit_event)
                .unwrap_or_else(|failure| {
                    tracing::error!(%failure, "retire persistent failure MM/ASID");
                    carrick_fatal!(
                        "kernel::terminal_settlement",
                        "retire persistent failure MM/ASID failed: {failure}"
                    );
                }),
        );
        drop(owner_set_edit);
        drop(topology);
        self.kernel.publish_process_terminal(terminal_publication);
        Ok(self.finish(terminal.into_result()))
    }

    pub(super) fn drive_thread_exit(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        code: i32,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration("thread exit lost exact context".to_owned())
            })?
            .retain_exact();
        let disposition =
            self.state
                .handle_persistent_thread_exit(&self.kernel, engine, code, self.traps);
        self.settle_persistent_thread_exit(engine, control, code, context, disposition)
    }

    pub(super) fn take_retained_memory_action(
        &mut self,
    ) -> Result<RetainedMemoryAction, RuntimeError> {
        match std::mem::replace(&mut self.phase, HvpatchProductionPhase::Resident) {
            HvpatchProductionPhase::RetainedMemoryRetry { action } => Ok(*action),
            other => {
                self.phase = other;
                Err(RuntimeError::Configuration(
                    "terminal memory action lost custody".to_owned(),
                ))
            }
        }
    }

    pub(super) fn drive_retained_memory(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        action: RetainedMemoryAction,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        if let RetainedMemoryAction::ThreadExit { code } = action {
            return self.drive_thread_exit(engine, control, code);
        }
        if let RetainedMemoryAction::CoreCapture { context, terminal } = action {
            return Ok(
                self.begin_persistent_process_terminal_with_claim(engine, terminal, context, None)
            );
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if let RetainedMemoryAction::ChildTid {
            context,
            address,
            tid,
        } = action
        {
            let current = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                RuntimeError::Configuration("child TID lost its exact context".into())
            })?;
            if current.thread().key() != context.thread().key()
                || current.task().key() != context.task().key()
                || current.shared().mm().id() != context.shared().mm().id()
            {
                return Err(
                    RuntimeError::Configuration("child TID changed incarnation".into()).into(),
                );
            }
            if let Some(error) =
                bootstrap_hvpatch_process_child_tid(context.task(), engine, address.raw(), tid)?
            {
                return self.wait_for_retained_memory(
                    engine,
                    control,
                    RetainedMemoryAction::ChildTid {
                        context,
                        address,
                        tid,
                    },
                    error,
                );
            }
            self.state
                .complete_precompleted_child(&self.kernel.reporter, 0)?;
            self.phase = HvpatchProductionPhase::Resident;
            return Ok(executor::ExecutorExit::Syscall);
        }
        self.phase = HvpatchProductionPhase::RetainedMemoryRetry {
            action: Box::new(action),
        };
        let result = self.drive_owned_memory_action(engine, control);
        self.route_poll_result(result)
    }

    fn drive_owned_memory_action(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let HvpatchProductionPhase::RetainedMemoryRetry { action } = &self.phase else {
            return Err(RuntimeError::Configuration(
                "terminal memory driver lost action".to_owned(),
            )
            .into());
        };
        let saved = match action.as_ref() {
            RetainedMemoryAction::ExecDrain { context, .. }
            | RetainedMemoryAction::ProcessFinish { context, .. } => context,
            RetainedMemoryAction::CoreCapture { .. } => {
                return Err(RuntimeError::Configuration(
                    "core capture reached the child-TID drain".to_owned(),
                )
                .into());
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            RetainedMemoryAction::ChildTid { .. } => unreachable!("child TID handled before drain"),
            RetainedMemoryAction::ThreadExit { .. } => {
                return Err(RuntimeError::Configuration(
                    "terminal memory driver received thread exit".to_owned(),
                )
                .into());
            }
        };
        let current = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration("terminal clear drain lost context".to_owned())
            })?
            .retain_exact();
        if current.thread().key() != saved.thread().key()
            || current.task().key() != saved.task().key()
            || current.shared().mm().id() != saved.shared().mm().id()
        {
            return Err(RuntimeError::Configuration(
                "terminal clear drain changed incarnation".to_owned(),
            )
            .into());
        }
        if let Err(disposition) = self.state.drain_child_tid_clears(&self.kernel, engine) {
            return match disposition {
                threads::PersistentThreadExitDisposition::Memory(error) => {
                    let action = self.take_retained_memory_action()?;
                    self.wait_for_retained_memory(engine, control, action, error)
                }
                threads::PersistentThreadExitDisposition::Busy { observed_epoch } => {
                    let context = current.retain_exact();
                    let action = self.take_retained_memory_action()?;
                    Ok(self.park_thread_exit_retry(
                        &context,
                        observed_epoch,
                        HvpatchProductionPhase::RetainedMemoryRetry {
                            action: Box::new(action),
                        },
                    ))
                }
                threads::PersistentThreadExitDisposition::Failed(error) => Err(error.into()),
                threads::PersistentThreadExitDisposition::Done(_) => Err(
                    RuntimeError::Configuration("clear drain returned guest completion".to_owned())
                        .into(),
                ),
            };
        }
        match self.take_retained_memory_action()? {
            RetainedMemoryAction::ExecDrain { context: _, owner } => {
                let finished = self
                    .state
                    .finish_prepared_execve_drain(&self.kernel, engine, &self.completion, *owner)
                    .map_err(ProductionHvpatchPollError::from_exec_failure)?;
                self.state.finish_child_tid_drain();
                self.finish_exec_suffix(engine, control, finished)
            }
            RetainedMemoryAction::ProcessFinish { context, terminal } => self
                .finalize_persistent_process_terminal(engine, control, context, terminal)
                .map_err(|error| match error {
                    ProductionHvpatchPollError::Runtime(error) => {
                        ProductionHvpatchPollError::TerminalOwner(error)
                    }
                    other => other,
                }),
            RetainedMemoryAction::CoreCapture { .. } => Err(RuntimeError::Configuration(
                "drain changed into a core capture".to_owned(),
            )
            .into()),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            RetainedMemoryAction::ChildTid { .. } => unreachable!("child TID handled before drain"),
            RetainedMemoryAction::ThreadExit { .. } => Err(RuntimeError::Configuration(
                "drain changed into a thread exit".to_owned(),
            )
            .into()),
        }
    }

    fn wait_for_retained_memory(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        action: RetainedMemoryAction,
        error: carrick_guest_mem::MemoryPrepareError,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        self.phase = HvpatchProductionPhase::RetainedMemoryRetry {
            action: Box::new(action),
        };
        let result = self.wait_for_owned_memory_action(engine, control, error);
        self.route_poll_result(result)
    }

    fn wait_for_owned_memory_action(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        error: carrick_guest_mem::MemoryPrepareError,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        use carrick_guest_mem::MemoryPrepareError;
        match error {
            MemoryPrepareError::OwnerWait(wait) => {
                self.park_retained_memory_owner(engine, control, wait)
            }
            MemoryPrepareError::Supply(request) => {
                if let Some(wait) = self.supply_owner_memory(engine, request)? {
                    let wait = match wait {
                        OwnerSupplyWait::Owner(wait) => MemoryPrepareError::OwnerWait(wait),
                        OwnerSupplyWait::Physical(wait) => MemoryPrepareError::Physical(wait),
                    };
                    return self.wait_for_owned_memory_action(engine, control, wait);
                }
                let action = self.take_retained_memory_action()?;
                self.drive_retained_memory(engine, control, action)
            }
            MemoryPrepareError::Physical(wait) => {
                let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration("clear wait lost context".to_owned())
                })?;
                let runtime = self.kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration("clear wait lost runtime".to_owned())
                })?;
                let scheduler = runtime.continuation_services(context.kernel()).0;
                let (subscription, ready) = wait.0.enroll(registration_wake_callback(
                    scheduler,
                    context.thread().key(),
                    false,
                ));
                let action = self.take_retained_memory_action()?;
                if ready || wait.0.is_ready() {
                    drop(subscription);
                    return self.drive_retained_memory(engine, control, action);
                }
                self.phase = HvpatchProductionPhase::ResumeRetainedPhysical {
                    action: Box::new(action),
                    wait,
                    _subscription: subscription,
                };
                Ok(self.suspend(
                    HvpatchLoopSuspension::BlockedContinuation,
                    executor::ExecutorExit::Blocked(
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    ),
                ))
            }
            other => Err(RuntimeError::Configuration(format!(
                "prepare clear-child-tid: {other:?}"
            ))
            .into()),
        }
    }

    /// Complete or park a guest thread's logical exit. `Busy` parks the
    /// job with a reservation-change subscription and schedules a retry
    /// through `HvpatchProductionPhase::RetryThreadExit` — the executor
    /// must NOT block in the exit wait, because the reservation holder (an
    /// exec survivor's terminal path) may be waiting for this exact
    /// executor's ASID acknowledgement (the execfromthread ABBA wedge).
    fn settle_persistent_thread_exit(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        code: i32,
        context: carrick_kernel::kernel::KernelContext,
        disposition: threads::PersistentThreadExitDisposition,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        Ok(match disposition {
            threads::PersistentThreadExitDisposition::Failed(error) => return Err(error.into()),
            threads::PersistentThreadExitDisposition::Memory(error) => {
                return self.wait_for_retained_memory(
                    engine,
                    control,
                    RetainedMemoryAction::ThreadExit { code },
                    error,
                );
            }
            threads::PersistentThreadExitDisposition::Done(VcpuLoopOutcome::ThreadDone) => {
                self.publish_host_thread_retirement(&context);
                self.finish(Ok(VcpuLoopOutcome::ThreadDone))
            }
            threads::PersistentThreadExitDisposition::Done(
                outcome @ VcpuLoopOutcome::ProcessExit(_),
            ) => {
                self.publish_host_thread_retirement(&context);
                self.terminal_runtime = PersistentTerminalRuntimeState::Withdrawn;
                self.begin_persistent_process_terminal(
                    engine,
                    PersistentTerminal::from_outcome(outcome),
                    context,
                )
            }
            threads::PersistentThreadExitDisposition::Done(VcpuLoopOutcome::TrapLimit(_)) => {
                carrick_fatal!(
                    "kernel::thread_settlement",
                    "Unhandled thread exit disposition during persistent thread settlement"
                )
            }
            threads::PersistentThreadExitDisposition::Busy { observed_epoch } => {
                if self.kernel.process_exiting()
                    || thread_should_finish_for_exec_replacement(
                        &self.state.registry,
                        self.state.this_tid,
                    )
                {
                    // Ownership passed (see the drain gate): the process
                    // terminal or an exec replacement retires this thread's
                    // row; parking would strand past retirement.
                    self.state.trace_hvpatch_thread_terminal(
                        carrick_observability::probes::HvpatchThreadTerminalReason::ProcessTerminalLoser,
                        1,
                    );
                    if !self.state.thread_exit_withdrawn {
                        let _ = self
                            .state
                            .withdraw_persistent_terminal_owner_runtime(&self.kernel);
                        self.state.thread_exit_withdrawn = true;
                    }
                    self.state.handoff_child_tid_clear();
                    return Ok(self.finish(Ok(VcpuLoopOutcome::ThreadDone)));
                }
                self.park_thread_exit_retry(
                    &context,
                    observed_epoch,
                    HvpatchProductionPhase::RetryThreadExit { code },
                )
            }
        })
    }

    fn publish_host_thread_retirement(&self, context: &carrick_kernel::kernel::KernelContext) {
        threads::publish_host_thread_retirement(context);
    }

    /// Park a Busy thread exit as a Blocked job subscribed to the kernel
    /// reservation-change epoch, retrying through `retry_phase`. The wake
    /// is the plain key-addressed `Scheduler::wake`: while the task is
    /// LIVE it rolls the submission authority correctly, and the drain
    /// invariant (the terminal owner's sibling drain waits for member jobs
    /// and wakes removed members BEFORE the task exit commits) guarantees
    /// the task is live whenever this park still needs a wake. A wake that
    /// races retirement anyway fails with UnknownThread and is discarded —
    /// never an abort (only a generation-observer bypass can abort, which
    /// this path does not do).
    fn park_thread_exit_retry(
        &mut self,
        context: &carrick_kernel::kernel::KernelContext,
        observed_epoch: u64,
        retry_phase: HvpatchProductionPhase,
    ) -> executor::ExecutorExit {
        let scheduler = self
            .kernel
            .hvpatch_runtime
            .as_ref()
            .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during thread exit retry park"))
            .continuation_services(context.kernel())
            .0;
        // A `None` subscription means the epoch already moved and the
        // callback (wake) already fired — parking is still correct: the
        // pending wake resumes the retry immediately.
        self.state.thread_exit_retry_subscription =
            threads::subscribe_thread_exit_retry(context, scheduler, observed_epoch);
        tracing::info!(
            thread = ?context.thread().key(),
            observed_epoch,
            "thread-exit retry parks"
        );
        self.phase = retry_phase;
        self.suspend(
            HvpatchLoopSuspension::TerminalSiblingDrain,
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState,
            ),
        )
    }

    fn begin_persistent_process_terminal(
        &mut self,
        engine: &mut E,
        terminal: PersistentTerminal,
        context: carrick_kernel::kernel::KernelContext,
    ) -> executor::ExecutorExit {
        let receipt = self
            .kernel
            .try_claim_persistent_process_exit(self.state.this_tid)
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "claim persistent process terminal owner");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "claim persistent process terminal owner failed: {failure}"
                );
            });
        self.begin_persistent_process_terminal_with_claim(engine, terminal, context, Some(receipt))
    }

    fn begin_persistent_process_terminal_from_exec(
        &mut self,
        engine: &mut E,
        terminal: PersistentTerminal,
        pending: PendingExecTerminal,
    ) -> executor::ExecutorExit {
        let _ = self.state.pending_exec_replacement.take();
        let PendingExecTerminal { context, handoff } = pending;
        let receipt = handoff.claim_process_exit().unwrap_or_else(|failure| {
            match &terminal {
                PersistentTerminal::Error(original) => {
                    tracing::error!(%original, %failure, "claim exec terminal handoff owner");
                }
                PersistentTerminal::Outcome { .. } => {
                    tracing::error!(%failure, "claim exec terminal handoff owner");
                }
            }
            carrick_fatal!(
                "hvpatch::exec_terminal",
                "claim exec terminal handoff owner failed: {failure}"
            );
        });
        self.state.service_kernel_context = Some(context.retain_exact());
        self.state.kernel_thread = Some(Arc::clone(context.thread()));
        if receipt.claim == ProcessExitClaim::Owner {
            self.kernel.begin_process_exit();
        }
        self.begin_persistent_process_terminal_with_claim(engine, terminal, context, Some(receipt))
    }

    fn begin_persistent_process_terminal_with_claim(
        &mut self,
        engine: &mut E,
        terminal: PersistentTerminal,
        context: carrick_kernel::kernel::KernelContext,
        receipt: Option<ProcessExitClaimReceipt>,
    ) -> executor::ExecutorExit {
        // `None`: this is the won, armed owner rerunning a retained core
        // capture; it claims and arms nothing again.
        if let Some(receipt) = receipt {
            match receipt.claim {
                ProcessExitClaim::LostToExec | ProcessExitClaim::AlreadyOwned => {
                    self.state.trace_hvpatch_thread_terminal(
                        carrick_observability::probes::HvpatchThreadTerminalReason::ProcessTerminalLoser,
                        2,
                    );
                    if self.terminal_runtime == PersistentTerminalRuntimeState::Resident {
                        if let Err(error) = self.state.capture_child_tid_clear() {
                            return self.finish(Err(error));
                        }
                        if !self.state.thread_exit_withdrawn {
                            let _ = self
                                .state
                                .withdraw_persistent_terminal_owner_runtime(&self.kernel);
                            self.state.thread_exit_withdrawn = true;
                        }
                        self.terminal_runtime = PersistentTerminalRuntimeState::Withdrawn;
                    }
                    self.state.handoff_child_tid_clear();
                    return self.finish(Ok(VcpuLoopOutcome::ThreadDone));
                }
                ProcessExitClaim::Pending => {
                    tracing::info!(tid = ?self.state.this_tid, "process-terminal claim PENDING parks");
                    let scheduler = self
                        .kernel
                        .hvpatch_runtime
                        .as_ref()
                        .unwrap_or_else(|| carrick_fatal!("kernel::runtime_binding", "A pending terminal claim cannot subscribe its exact thread without the Kernel HVPatch runtime"))
                        .continuation_services(context.kernel())
                        .0;
                    let thread = context.thread().key();
                    let subscription = self.kernel.clone_admission.subscribe_change(
                        receipt.change_epoch,
                        Arc::new(move || {
                            let _ = scheduler.wake(thread);
                        }),
                    );
                    self.phase = HvpatchProductionPhase::TerminalClaimRetry {
                        terminal,
                        context,
                        _subscription: subscription,
                    };
                    return self.suspend(
                        HvpatchLoopSuspension::TerminalSiblingDrain,
                        executor::ExecutorExit::Blocked(
                            carrick_kernel::kernel::objects::BlockedReason::ChildState,
                        ),
                    );
                }
                ProcessExitClaim::Owner => {
                    self.terminal_settlement
                        .arm_process_owner()
                        .unwrap_or_else(|failure| {
                            tracing::error!(%failure, "arm persistent terminal result owner");
                            carrick_fatal!(
                                "kernel::terminal_settlement",
                                "arm persistent terminal result owner failed: {failure}"
                            );
                        });
                }
            }
        }
        let mut terminal = terminal;
        if let PersistentTerminal::Outcome {
            ref outcome,
            ref mut prepared_core,
        } = terminal
        {
            let terminating_signal = match outcome {
                VcpuLoopOutcome::ProcessExit(run) | VcpuLoopOutcome::TrapLimit(run) => {
                    run.terminating_signal
                }
                VcpuLoopOutcome::ThreadDone => None,
            };
            if let Some(fatal) = fatal_for_terminal_owner(
                self.kernel
                    .fatal_signal
                    .recorded_for(self.state.fatal_image_generation),
                self.state.fatal_image_generation,
                self.state.linux_tid,
                terminating_signal,
            ) {
                match self
                    .state
                    .capture_core_for_publication(&self.kernel, engine, fatal)
                {
                    Ok(CoreCaptureAttempt::Done(prepared)) => *prepared_core = prepared,
                    Ok(CoreCaptureAttempt::Wait(wait)) => {
                        // Not now: keep the capture, release this executor and
                        // enrol on the holder's release at the next poll.
                        let wait = match wait {
                            carrick_hal::core_read::CoreReadWait::Owner(wait) => {
                                carrick_guest_mem::MemoryPrepareError::OwnerWait(wait)
                            }
                            carrick_hal::core_read::CoreReadWait::Physical(wait) => {
                                carrick_guest_mem::MemoryPrepareError::Physical(wait)
                            }
                        };
                        self.phase = HvpatchProductionPhase::EnrollRetainedMemory {
                            action: Box::new(RetainedMemoryAction::CoreCapture {
                                context,
                                terminal,
                            }),
                            wait,
                        };
                        return self.suspend(
                            HvpatchLoopSuspension::TerminalSiblingDrain,
                            executor::ExecutorExit::Yielded,
                        );
                    }
                    // A broken invariant, never a wait: only this capture could
                    // lower that gate. It costs the core, never the carrier
                    // (no new fatal site: the authority-debt ceiling holds).
                    Err(CoreCaptureError::OwnGate(wait)) => {
                        tracing::error!(
                            ?wait,
                            "core capture invariant broken: a read waited on its own gate"
                        );
                        *prepared_core = None;
                    }
                    Err(CoreCaptureError::Runtime(error)) => {
                        tracing::warn!(%error, "capture core for publication");
                        *prepared_core = None;
                    }
                }
            }
        }
        if let Err(error) = self.state.capture_child_tid_clear() {
            return self.finish(Err(error));
        }
        // Withdraw runtime execution immediately, but retain the exact Kernel
        // thread/generation through drain and topology retries. Their callbacks
        // wake this owner by that key; retiring it here loses the only wake.
        if self.terminal_runtime == PersistentTerminalRuntimeState::Resident {
            self.state
                .withdraw_persistent_terminal_owner_runtime(&self.kernel);
            self.terminal_runtime = PersistentTerminalRuntimeState::Withdrawn;
        }
        drop(self.state.guest_execution.take());
        let drain = self
            .state
            .begin_persistent_exit_sibling_drain(&self.kernel, self.completion.id())
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "begin persistent failure sibling drain");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "begin persistent failure sibling drain failed: {failure}"
                );
            });
        if drain.is_ready() {
            let completions = self
                .state
                .finish_persistent_sibling_drain(&self.completion)
                .unwrap_or_else(|failure| {
                    tracing::error!(%failure, "finish persistent failure sibling drain");
                    carrick_fatal!(
                        "kernel::terminal_settlement",
                        "finish persistent failure sibling drain failed: {failure}"
                    );
                });
            self.kernel
                .process_physical_retirement
                .publish(completions)
                .unwrap_or_else(|failure| {
                    tracing::error!(%failure, "publish persistent process physical retirement");
                    carrick_fatal!(
                        "kernel::terminal_settlement",
                        "publish persistent process physical retirement failed: {failure}"
                    );
                });
            self.phase = HvpatchProductionPhase::RetainedMemoryRetry {
                action: Box::new(RetainedMemoryAction::ProcessFinish { context, terminal }),
            };
            return self.suspend(
                HvpatchLoopSuspension::TerminalSiblingDrain,
                executor::ExecutorExit::Yielded,
            );
        }
        self.phase = HvpatchProductionPhase::TerminalProcessDrain {
            terminal,
            context,
            drain,
        };
        self.suspend(
            HvpatchLoopSuspension::TerminalSiblingDrain,
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState,
            ),
        )
    }

    fn suspend_for_process_quiesce(
        &mut self,
        engine: &E,
        _control: &executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<Option<executor::ExecutorExit>, RuntimeError> {
        let Some(barrier) = self.state.process_fork_barrier.as_ref().map(Arc::clone) else {
            return Ok(None);
        };
        if !barrier.is_quiescing() {
            return Ok(None);
        }
        let _ = self.state.stash_parked_registers(engine);
        if self
            .state
            .publish_crash_registers_if_requested(engine)
            .is_err()
        {
            self.state.withdraw_from_crash_capture();
        }
        let context = match self.state.service_kernel_context.as_ref() {
            Some(context) => context.retain_exact(),
            None => self
                .kernel
                .dispatcher
                .capture_kernel_context(self.state.linux_tid)
                .map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "quiescing HVPatch task lost Kernel context: {error}"
                    ))
                })?,
        };
        self.state.service_kernel_context = Some(context.retain_exact());
        let scheduler = self
            .kernel
            .hvpatch_runtime
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::quiesce_barrier",
                    "Missing quiesce barrier reference when suspending for process quiesce"
                )
            })
            .continuation_services(context.kernel())
            .0;
        let thread = context.thread().key();
        loop {
            let observed = barrier.publication_generation();
            let wake_scheduler = Arc::clone(&scheduler);
            // Wake on ANY event, not only `Released`: the barrier's listeners
            // are one-shot and every publication consumes them, so a `Raised`
            // from the next fork on this (per-mm, so vfork/CLONE_VM-shared)
            // barrier would otherwise eat the subscription and the `Released`
            // that follows would reach nobody -- the forkexecstorm wedge. A
            // spurious wake costs one trip through this loop, which re-checks
            // `is_quiescing()` and re-parks.
            let enrollment = barrier.subscribe_quiesce(
                observed,
                Arc::new(move |_event| {
                    let _ = wake_scheduler.wake(thread);
                }),
            );
            match enrollment {
                carrick_thread::fork_quiesce::QuiesceEnrollment::Ready(event)
                    if event.kind == carrick_thread::fork_quiesce::QuiesceEventKind::Released =>
                {
                    return Ok(None);
                }
                carrick_thread::fork_quiesce::QuiesceEnrollment::Ready(_) => continue,
                carrick_thread::fork_quiesce::QuiesceEnrollment::Subscribed(subscription) => {
                    self.phase = HvpatchProductionPhase::ResumeForkQuiesce {
                        _subscription: subscription,
                    };
                    let exit = self.suspend(
                        HvpatchLoopSuspension::InitialAdmission,
                        executor::ExecutorExit::Quiesced,
                    );
                    barrier.notify_quiesced_progress();
                    return Ok(Some(exit));
                }
            }
        }
    }

    fn suspend_for_job_control(
        &mut self,
        engine: &mut E,
        _control: &executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<Option<executor::ExecutorExit>, RuntimeError> {
        let context = match self.state.service_kernel_context.as_ref() {
            Some(context) => context.retain_exact(),
            None => {
                let context = self
                    .kernel
                    .dispatcher
                    .capture_kernel_context(self.state.linux_tid)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "capture kernel context for job control: {error}"
                        ))
                    })?;
                self.state.service_kernel_context = Some(context.retain_exact());
                context
            }
        };
        let task = context.task();
        let ptrace_stop_settled = match context.kernel().settle_task_ptrace_stop(task.key().id) {
            carrick_kernel::kernel::objects::PtraceStopSettlement::NotPtraceStopped => false,
            carrick_kernel::kernel::objects::PtraceStopSettlement::Stopped
            | carrick_kernel::kernel::objects::PtraceStopSettlement::Resumed { .. } => true,
        };
        if !task.is_job_control_stopped() && !ptrace_stop_settled {
            return Ok(None);
        }
        self.state.withdraw_from_crash_capture();
        self.state
            .publish_thread_run_state(carrick_kernel::run_state::RunState::Blocked, 'T');

        let scheduler = self
            .kernel
            .hvpatch_runtime
            .as_ref()
            .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during job control suspension"))
            .continuation_services(context.kernel())
            .0;
        let thread = context.thread().key();

        while task.is_job_control_stopped() {
            let observed = task.wake_generation();
            let wake_scheduler = Arc::clone(&scheduler);
            let enrollment = task.subscribe_wake(
                observed,
                Arc::new(move |_| {
                    let _ = wake_scheduler.wake(thread);
                }),
            );
            match enrollment {
                carrick_kernel::kernel::objects::TaskWakeEnrollment::Ready(_) => {
                    if !task.is_job_control_stopped() {
                        break;
                    }
                    continue;
                }
                carrick_kernel::kernel::objects::TaskWakeEnrollment::Subscribed(subscription) => {
                    if !task.is_job_control_stopped() {
                        break;
                    }
                    self.phase = HvpatchProductionPhase::ResumeJobControlStop {
                        _subscription: subscription,
                    };
                    let exit = self.suspend(
                        HvpatchLoopSuspension::BlockedContinuation,
                        executor::ExecutorExit::Blocked(
                            carrick_kernel::kernel::objects::BlockedReason::HostWait,
                        ),
                    );
                    return Ok(Some(exit));
                }
            }
        }
        if let Some(fault) = context.kernel().take_ptrace_resume_fault(task.key().id) {
            if let Some(outcome) = deliver_fault_signal(
                &self.kernel,
                &context,
                engine,
                self.state.this_tid,
                self.state.fatal_image_generation,
                signal::FaultSignal::from(fault),
                self.traps,
            )? {
                return Ok(Some(self.enter_terminal_with_outcome(engine, outcome)));
            }
            return Ok(None);
        }
        if ptrace_stop_settled
            && let Some(outcome) = service_signals_threaded(
                &self.kernel,
                &context,
                engine,
                self.state.this_tid,
                self.state.fatal_image_generation,
                None,
                None,
                None,
                None,
                self.traps,
            )?
        {
            return Ok(Some(self.enter_terminal_with_outcome(engine, outcome)));
        }
        Ok(None)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[allow(clippy::too_many_arguments)]
    fn rollback_published_hvpatch_clone<M: threads::CloneTidMemory>(
        &self,
        memory: &mut M,
        context: &carrick_kernel::kernel::KernelContext,
        generation: carrick_kernel::kernel::objects::ExecutionGeneration,
        tid: ThreadId,
        tid_outputs: &threads::CloneTidOutputTransaction,
        logical: Option<PreparedHvpatchLogicalJob>,
        registry_installed: bool,
    ) {
        let completion = logical.as_ref().map(|logical| logical.completion.clone());
        // Dropping the logical job first retires its exact task backend/carrier
        // registration. No scheduler or Kernel row can be retired while a live
        // backend still has authority to mutate the child MM.
        drop(logical);
        let runtime = self.kernel.hvpatch_runtime.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::clone_rollback",
                "Missing parent execution context during clone publication rollback"
            )
        });
        let process = self.kernel.hvpatch_process.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runtime_binding",
                "Missing HVPatch runtime binding on KernelState during clone rollback"
            )
        });
        let scheduler = runtime.continuation_services(context.kernel()).0;
        executor::retire_failed_hvpatch_clone_authority(
            &scheduler,
            process.kernel_graph(),
            context,
            generation,
            |thread, generation| runtime.persistent_bindings().retire(thread, generation),
        )
        .map(|retirement| {
            // A child that settled terminally before the rollback reached it
            // is not a rollback failure. This used to abort the carrier: an
            // executor claimed the child's pre-activation generation, could
            // not resolve its binding, settled it
            // `Failed { SnapshotRestoreFailed }`, and this rollback then
            // found that Failed generation and killed every Linux process in
            // the carrier. The claim itself is now unrepresentable (the
            // thread's pre-publication reservation outlives the authority
            // this rollback drops), and the outcome of reaching this state by
            // any other route is a guest-visible clone failure, not a dead
            // carrier.
            if let executor::FailedCloneRetirement::AlreadySettled(state) = retirement {
                tracing::error!(
                    thread = ?context.thread().key(),
                    ?generation,
                    ?state,
                    "HVPatch clone rollback found its child already settled; failing the clone"
                );
            }
        })
        .unwrap_or_else(|error| {
            eprintln!("carrick: FATAL: authoritative HVPatch clone rollback: {error}");
            carrick_fatal!(
                "hvpatch::clone_rollback",
                "authoritative HVPatch clone rollback failed: {error}"
            );
        });
        if registry_installed {
            self.state.registry.exit(tid);
        }
        tid_outputs.rollback(memory).unwrap_or_else(|error| {
            eprintln!("carrick: FATAL: restore published HVPatch clone TID outputs: {error}");
            carrick_fatal!(
                "hvpatch::clone_rollback",
                "restore published HVPatch clone TID outputs failed: {error}"
            );
        });
        if let Some(completion) = completion {
            let id = completion.id();
            let _ = self.state.threads.take_by_id(id);
            // Completion is the final irrevocable publication. Every backend,
            // binding, scheduler, Kernel, registry, handle, and copyout owner
            // above is gone before a waiter can observe it.
            completion.publish();
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) fn spawn_persistent_hvpatch_clone_thread<M, O>(
        &mut self,
        memory: &mut M,
        _control: &mut executor::HvpatchQuantumControl<'_, '_>,
        parent_context: &carrick_kernel::kernel::KernelContext,
        request: HvpatchCloneThreadRequest,
        retry_prepared: Option<carrick_kernel::kernel::PreparedThreadClone>,
        ops: &mut O,
    ) -> Result<PersistentHvpatchCloneAttempt, RuntimeError>
    where
        M: threads::CloneTidMemory + 'static,
        O: HvpatchCloneBackendOps<M>,
    {
        let HvpatchCloneThreadRequest {
            stack,
            tls,
            flags,
            parent_tid_addr,
            child_tid_addr,
            clear_child_tid_addr,
        } = request;

        let clone_permit = match self.kernel.enroll_thread_clone() {
            CloneEnrollment::Admitted(permit) => permit,
            CloneEnrollment::Deferred { observed_epoch } => {
                // A sibling's process fork has admission closed while it
                // publishes its child. Linux serializes the two; park until
                // that close lifts and enroll again, keeping any prepared
                // clone state for the retry.
                let scheduler = self
                    .kernel
                    .hvpatch_runtime
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("kernel::runtime_binding", "Missing HVPatch runtime reference when constructing the clone-admission deferral wake callback"))
                    .continuation_services(parent_context.kernel())
                    .0;
                let thread = parent_context.thread().key();
                let subscription = self.kernel.clone_admission.subscribe_change(
                    observed_epoch,
                    Arc::new(move || {
                        let _ = scheduler.wake(thread);
                    }),
                );
                tracing::debug!("thread clone deferred behind a sibling fork's admission close");
                return Ok(PersistentHvpatchCloneAttempt::Wait {
                    prepared: retry_prepared,
                    subscription: CloneRetrySubscription::Admission {
                        _subscription: subscription,
                    },
                });
            }
            CloneEnrollment::Refused => {
                carrick_kernel::event_ring::rec_clone_refusal(
                    parent_context,
                    carrick_kernel::event_ring::CloneRefusalProducer::AdmissionRefused,
                );
                // A guest-visible resource failure must never be silent: EAGAIN
                // from thread admission under NO real pressure has meant a leaked
                // permit/lease before, and the guest's own report ("failed to
                // spawn thread") cannot say which side refused.
                tracing::warn!("thread clone admission refused; clone(2) = EAGAIN");
                return Ok(PersistentHvpatchCloneAttempt::Complete(
                    threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
                ));
            }
        };
        if self.kernel.process_exiting() || clone_permit.is_cancelled() {
            carrick_kernel::event_ring::rec_clone_refusal(
                parent_context,
                carrick_kernel::event_ring::CloneRefusalProducer::Cancelled,
            );
            tracing::warn!(
                exiting = self.kernel.process_exiting(),
                "thread clone raced exec/exit cancellation; clone(2) = EAGAIN"
            );
            return Ok(PersistentHvpatchCloneAttempt::Complete(
                threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
            ));
        }
        let plan = match carrick_kernel::kernel::ClonePlan::from_flags(
            carrick_abi::LinuxCloneFlags::from_bits_retain(flags),
        ) {
            Ok(plan) => plan,
            Err(_) => {
                return Ok(PersistentHvpatchCloneAttempt::Complete(
                    threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EINVAL),
                ));
            }
        };
        let process = self.kernel.hvpatch_process.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("persistent thread clone has no HVPatch process".to_owned())
        })?;
        let wait_for_change = |observed, prepared| {
            let runtime = self
                .kernel
                .hvpatch_runtime
                .as_ref()
                .unwrap_or_else(|| carrick_fatal!("hvpatch::task_backend_lifecycle", "Missing HVPatch runtime reference when constructing the reservation-change wake callback for a deferred thread clone"));
            let scheduler = runtime.continuation_services(parent_context.kernel()).0;
            let thread = parent_context.thread().key();
            let callback: Arc<dyn Fn() + Send + Sync + 'static> = Arc::new(move || {
                let _ = scheduler.wake(thread);
            });
            let subscription = process
                .kernel_graph()
                .subscribe_reservation_change(observed, callback);
            PersistentHvpatchCloneAttempt::Wait {
                prepared,
                subscription: CloneRetrySubscription::Reservation {
                    _subscription: subscription,
                },
            }
        };
        let prepared = if let Some(prepared) = retry_prepared {
            prepared
        } else {
            let observed = process.kernel_graph().reservation_epoch();
            let reservation =
                match process
                    .kernel_graph()
                    .reserve_thread_clone(parent_context, plan, None)
                {
                    Ok(reservation) => reservation,
                    Err(carrick_kernel::kernel::KernelOperationError::TaskBusy(_)) => {
                        return Ok(wait_for_change(observed, None));
                    }
                    Err(
                        error
                        @ carrick_kernel::kernel::KernelOperationError::ProcessLimitExceeded {
                            ..
                        },
                    ) => {
                        // clone(2) EAGAIN: the caller's real uid is at its
                        // RLIMIT_NPROC soft limit (setrlimit(2)). The pool
                        // claim is the enforcement point; nothing was
                        // published or copied out.
                        carrick_kernel::event_ring::rec_clone_refusal(
                            parent_context,
                            carrick_kernel::event_ring::CloneRefusalProducer::Nproc,
                        );
                        tracing::debug!(%error, "thread clone refused; clone(2) = EAGAIN");
                        return Ok(PersistentHvpatchCloneAttempt::Complete(
                            threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
                        ));
                    }
                    Err(carrick_kernel::kernel::KernelOperationError::Id(
                        carrick_kernel::kernel::IdError::StorageRequired
                        | carrick_kernel::kernel::IdError::Exhausted,
                    )) => {
                        return Ok(PersistentHvpatchCloneAttempt::Complete(
                            threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
                        ));
                    }
                    Err(error) => {
                        return Err(RuntimeError::Configuration(format!(
                            "reserve persistent HVPatch thread clone: {error}"
                        )));
                    }
                };
            let linux_tid = reservation.tid();
            let tid = ThreadId::from_guest_supplied_tid(linux_tid.raw());
            reservation.prepare(tid).map_err(|error| {
                RuntimeError::Configuration(format!(
                    "prepare persistent HVPatch thread clone: {error}"
                ))
            })?
        };
        let observed = process.kernel_graph().reservation_epoch();
        let prepared = match prepared.try_reserve_publication().map_err(|error| {
            RuntimeError::Configuration(format!(
                "reserve persistent HVPatch thread publication: {error}"
            ))
        })? {
            carrick_kernel::kernel::ThreadPublicationReservationAttempt::Reserved(prepared) => {
                prepared
            }
            carrick_kernel::kernel::ThreadPublicationReservationAttempt::Busy(prepared) => {
                return Ok(wait_for_change(observed, Some(prepared)));
            }
        };
        let linux_tid = prepared.tid();
        let visible_tid = prepared.visible_tid();
        let tid = ThreadId::from_guest_supplied_tid(linux_tid.raw());
        let mut tid_outputs = match threads::CloneTidOutputTransaction::capture(
            memory,
            parent_tid_addr,
            child_tid_addr,
        ) {
            Ok(outputs) => outputs,
            Err(threads::CloneTidCaptureError::Errno(errno)) => {
                return Ok(PersistentHvpatchCloneAttempt::Complete(
                    threads::CloneThreadSpawn::Errno(errno),
                ));
            }
            Err(threads::CloneTidCaptureError::Owner(action)) => {
                return Ok(PersistentHvpatchCloneAttempt::OwnerMemory(action));
            }
        };
        let (task_key, thread_key, mm, expected_generation) =
            prepared.prepared_execution_identity();
        let mm_binding = process.mm_binding().ok_or_else(|| {
            RuntimeError::Configuration(
                "persistent HVPatch clone has no MM/ASID binding".to_owned(),
            )
        })?;
        let asid_generation = process.asid_generation();
        let carrier_identity = carrick_aarch64::task_only::CarrierTaskIdentity {
            task_serial: task_key.serial.raw(),
            thread_serial: thread_key.serial.raw(),
            execution_generation: expected_generation.raw(),
            linux_pid: process.pid(),
            linux_tid: linux_tid.raw(),
            asid: mm_binding.asid.raw(),
        };
        let child_syscall = self
            .state
            .syscall_completion
            .guest("clone child reservation lost parent completion token")?
            .syscall();
        let Some(child_runtime_reservation) = super::thread_adoption::reserve_thread_runtime(
            &self.kernel,
            &self.state,
            prepared.prepared_execution_identity().1,
            child_syscall,
        ) else {
            carrick_kernel::event_ring::rec_clone_refusal(
                parent_context,
                carrick_kernel::event_ring::CloneRefusalProducer::RuntimeReservation,
            );
            return Ok(PersistentHvpatchCloneAttempt::Complete(
                threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
            ));
        };
        let (prepared_backend, cpu) = ops.prepare(
            memory,
            carrier_identity,
            carrick_hal::GuestEntryRegs {
                return_value: 0,
                stack: Some(stack),
                tls,
            },
            mm.raw(),
            asid_generation,
        )?;
        match tid_outputs.publish_outcome(memory, visible_tid, tid) {
            threads::CloneTidPublishOutcome::Published => {}
            threads::CloneTidPublishOutcome::Fault => {
                tid_outputs.rollback(memory).map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "restore failed HVPatch clone TID copyout: {error}"
                    ))
                })?;
                ops.abort(prepared_backend)?;
                return Ok(PersistentHvpatchCloneAttempt::Complete(
                    threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EFAULT),
                ));
            }
            threads::CloneTidPublishOutcome::Owner(action) => {
                tid_outputs.rollback(memory).map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "restore suspended HVPatch clone TID copyout: {error}"
                    ))
                })?;
                ops.abort(prepared_backend)?;
                return Ok(PersistentHvpatchCloneAttempt::OwnerMemory(action));
            }
        }
        if let Err(error) =
            check_hvpatch_clone_failpoint(parent_context.task(), HvpatchCloneFailpoint::TidCopyout)
        {
            tid_outputs.rollback(memory).map_err(|rollback| {
                RuntimeError::Configuration(format!(
                    "restore failpoint HVPatch clone TID outputs: {rollback}"
                ))
            })?;
            ops.abort(prepared_backend)?;
            return Err(error);
        }
        let published = match prepared.commit_for_el1() {
            Ok(published) => published,
            Err(error) => {
                tid_outputs.rollback(memory).map_err(|rollback| {
                    RuntimeError::Configuration(format!(
                        "restore unpublished HVPatch clone TID outputs: {rollback}"
                    ))
                })?;
                ops.abort(prepared_backend)?;
                if matches!(
                    error,
                    carrick_kernel::kernel::KernelOperationError::HostBirthCapacity
                ) {
                    carrick_kernel::event_ring::rec_clone_refusal(
                        parent_context,
                        carrick_kernel::event_ring::CloneRefusalProducer::RuntimeReservation,
                    );
                    return Ok(PersistentHvpatchCloneAttempt::Complete(
                        threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN),
                    ));
                }
                return Err(RuntimeError::Configuration(format!(
                    "publish persistent HVPatch thread: {error}"
                )));
            }
        };
        let child_context = published
            .context()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "published HVPatch thread has no closed-gate context".to_owned(),
                )
            })?
            .retain_exact();
        let task_state = carrick_kernel::kernel::objects::MigratableTaskState {
            cpu,
            mm,
            asid_generation,
        };
        // The gate must stand BEFORE the child is Kernel-runnable: from here
        // a producer can wake it, and its submission is not admitted for
        // another few hundred lines. See
        // `Scheduler::publish_initial_task_state_gated`.
        let publishing_scheduler = self
            .kernel
            .hvpatch_runtime
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "persistent HVPatch clone has no runtime directory".to_owned(),
                )
            })?
            .continuation_services(child_context.kernel())
            .0;
        let generation = match publishing_scheduler
            .publish_initial_task_state_gated(child_context.thread(), task_state.clone())
        {
            Ok(generation) if generation == expected_generation => generation,
            Ok(generation) => {
                ops.abort(prepared_backend).unwrap_or_else(|error| {
                    eprintln!("carrick: FATAL: abort generation-drifted clone backend: {error}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "abort generation-drifted clone backend failed: {error}"
                    );
                });
                let runtime = self.kernel.hvpatch_runtime.as_ref().unwrap_or_else(|| {
                    carrick_fatal!(
                        "kernel::runtime_binding",
                        "Missing HVPatch runtime binding during generation drift clone retirement"
                    )
                });
                let scheduler = runtime.continuation_services(child_context.kernel()).0;
                executor::retire_failed_hvpatch_clone_authority(
                    &scheduler,
                    process.kernel_graph(),
                    &child_context,
                    generation,
                    |_, _| {},
                )
                .map(|_| ())
                .unwrap_or_else(|error| {
                    eprintln!("carrick: FATAL: retire generation-drifted clone: {error}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "retire generation-drifted clone failed: {error}"
                    );
                });
                tid_outputs.rollback(memory).unwrap_or_else(|error| {
                    eprintln!("carrick: FATAL: restore generation-drifted clone TIDs: {error}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "restore generation-drifted clone TIDs failed: {error}"
                    );
                });
                return Err(RuntimeError::Configuration(
                    "persistent HVPatch child execution generation drifted".to_owned(),
                ));
            }
            Err(error) => {
                ops.abort(prepared_backend).unwrap_or_else(|abort| {
                    eprintln!("carrick: FATAL: abort unpublished clone backend: {abort}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "abort unpublished clone backend failed: {abort}"
                    );
                });
                process
                    .kernel_graph()
                    .exit_thread(&child_context, None)
                    .unwrap_or_else(|retire| {
                        eprintln!("carrick: FATAL: retire unpublished clone: {retire}");
                        carrick_fatal!(
                            "hvpatch::clone_lifecycle",
                            "retire unpublished clone failed: {retire}"
                        );
                    });
                tid_outputs.rollback(memory).unwrap_or_else(|rollback| {
                    eprintln!("carrick: FATAL: restore published clone TIDs: {rollback}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "restore published clone TIDs failed: {rollback}"
                    );
                });
                return Err(RuntimeError::Configuration(format!(
                    "publish persistent HVPatch child execution state: {error}"
                )));
            }
        };
        let runtime = self.kernel.hvpatch_runtime.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runtime_binding",
                "Missing HVPatch runtime binding when committing clone task backend"
            )
        });
        let mut task_backend = match ops.commit(
            prepared_backend,
            runtime.carrier_tasks(child_context.kernel()),
        ) {
            Ok(state) => state,
            Err(error) => {
                let scheduler = runtime.continuation_services(child_context.kernel()).0;
                executor::retire_failed_hvpatch_clone_authority(
                    &scheduler,
                    process.kernel_graph(),
                    &child_context,
                    generation,
                    |_, _| {},
                )
                .map(|_| ())
                .unwrap_or_else(|retire| {
                    eprintln!("carrick: FATAL: retire carrier-commit clone: {retire}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "retire carrier-commit clone failed: {retire}"
                    );
                });
                tid_outputs.rollback(memory).unwrap_or_else(|rollback| {
                    eprintln!("carrick: FATAL: restore carrier-commit clone TIDs: {rollback}");
                    carrick_fatal!(
                        "hvpatch::clone_lifecycle",
                        "restore carrier-commit clone TIDs failed: {rollback}"
                    );
                });
                return Err(error);
            }
        };
        if let Err(error) = check_hvpatch_clone_failpoint(
            parent_context.task(),
            HvpatchCloneFailpoint::BackendCommit,
        ) {
            drop(task_backend);
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                None,
                false,
            );
            return Err(error);
        }
        let cow_identity = carrick_hal::FrameCowIdentity {
            linux_pid: process.pid(),
            linux_tid: linux_tid.raw(),
            mm: mm.raw(),
            asid: mm_binding.asid.raw(),
        };
        let cow_authority = Arc::new(KernelFrameCowAuthority {
            runtime: Arc::downgrade(&self.kernel),
            deferred_anonymous: self.kernel.dispatcher.deferred_anonymous_state(mm),
            kernel: Arc::clone(child_context.kernel()),
            mm,
            owner_inventory: ops.frame_cow_owner_inventory(&task_backend),
            tid,
            identity: cow_identity,
            pt_quiesce: self.kernel.dispatcher.pt_quiesce(),
        });
        let child_token = match Arc::clone(&cow_authority).issue_hvpatch_child_token(&child_context)
        {
            Ok(token) => token,
            Err(error) => {
                drop(task_backend);
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    None,
                    false,
                );
                return Err(RuntimeError::Configuration(error));
            }
        };
        if let Err(error) =
            lifecycle::bind_activate_child::<M, _>(ops, &mut task_backend, child_token, || {
                check_hvpatch_clone_failpoint(
                    parent_context.task(),
                    HvpatchCloneFailpoint::TokenBind,
                )
            })
        {
            drop(task_backend);
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                None,
                false,
            );
            return Err(error);
        }

        let child_runtime = match super::thread_adoption::adopt_thread_runtime::<E>(
            child_runtime_reservation,
            &child_context,
            None,
        ) {
            Ok(runtime) => runtime,
            Err(error) => {
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    None,
                    false,
                );
                return Err(error.into());
            }
        };
        let mut logical = match prepare_hvpatch_logical_job(HvpatchLogicalJobInput {
            kernel: child_runtime.kernel,
            state: child_runtime.state,
            task_backend: ops.make_binding_state(task_backend),
            context: child_context.retain_exact(),
            cpu: child_runtime.cpu.unwrap_or(task_state),
            generation,
            injected_lease: child_runtime.injected_lease,
            bootstrap_process_child: None,
            bootstrap_thread_child: true,
        }) {
            Ok(logical) => logical,
            Err(error) => {
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    None,
                    false,
                );
                return Err(RuntimeError::Trap(error));
            }
        };
        let dormant = match runtime.persistent_bindings().prepare_submission(
            &runtime.continuation_services(child_context.kernel()).0,
            executor::TaskSubmissionShape::ProcessBirth(child_runtime.submission),
            None,
            Arc::clone(child_context.thread()),
            generation,
            Arc::clone(&logical.binding),
        ) {
            Ok(dormant) => dormant,
            Err(error) => {
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    Some(logical),
                    false,
                );
                return Err(RuntimeError::Trap(error));
            }
        };
        self.state
            .registry
            .register_child_with_tid(tid, clear_child_tid_addr);
        enroll_persistent_process_member(&self.state.threads, &logical.terminal_settlement);
        if let Err(error) = check_hvpatch_clone_failpoint(
            parent_context.task(),
            HvpatchCloneFailpoint::RegistryHandle,
        ) {
            drop(dormant);
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                Some(logical),
                true,
            );
            return Err(error);
        }
        let started = match published.start_thread() {
            Ok(started) => started,
            Err(error) => {
                drop(dormant);
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    Some(logical),
                    true,
                );
                return Err(RuntimeError::Configuration(format!(
                    "open persistent HVPatch child start gate: {error}"
                )));
            }
        };
        let start_gate = match started
            .context()
            .thread()
            .take_opened_start_gate(generation)
        {
            Some(gate) => gate,
            None => {
                drop(dormant);
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    Some(logical),
                    true,
                );
                return Err(RuntimeError::Configuration(
                    "persistent HVPatch child lost opened start proof".to_owned(),
                ));
            }
        };
        if let Err(error) = logical.install_start_gate(start_gate) {
            drop(dormant);
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                Some(logical),
                true,
            );
            return Err(RuntimeError::Trap(error));
        }
        let proof = match logical.activation_proof() {
            Ok(proof) => proof,
            Err(error) => {
                drop(dormant);
                self.rollback_published_hvpatch_clone(
                    memory,
                    &child_context,
                    generation,
                    tid,
                    &tid_outputs,
                    Some(logical),
                    true,
                );
                return Err(RuntimeError::Trap(error));
            }
        };
        if let Err(error) =
            check_hvpatch_clone_failpoint(parent_context.task(), HvpatchCloneFailpoint::StartProof)
        {
            drop(dormant);
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                Some(logical),
                true,
            );
            return Err(error);
        }
        if let Err(error) = dormant.activate(
            &runtime.continuation_services(child_context.kernel()).0,
            Arc::clone(child_context.thread()),
            proof,
        ) {
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                Some(logical),
                true,
            );
            return Err(RuntimeError::Trap(error));
        }
        if let Err(error) =
            check_hvpatch_clone_failpoint(parent_context.task(), HvpatchCloneFailpoint::Activation)
        {
            self.rollback_published_hvpatch_clone(
                memory,
                &child_context,
                generation,
                tid,
                &tid_outputs,
                Some(logical),
                true,
            );
            return Err(error);
        }
        drop(clone_permit);
        Ok(PersistentHvpatchCloneAttempt::Complete(
            threads::CloneThreadSpawn::Started {
                internal: linux_tid,
                visible: visible_tid,
            },
        ))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) fn complete_persistent_hvpatch_clone(
        &mut self,
        engine: &mut E,
        spawned: threads::CloneThreadSpawn,
    ) -> Result<executor::ExecutorExit, RuntimeError> {
        let (completed_internal_tid, completed_visible_tid, completed_errno) = match spawned {
            threads::CloneThreadSpawn::Started { internal, visible } => {
                self.state
                    .complete_returned(engine, &self.kernel, i64::from(visible))?;
                (internal.raw(), visible, 0)
            }
            threads::CloneThreadSpawn::Errno(errno) => {
                self.state
                    .complete_returned(engine, &self.kernel, errno.guest_retval())?;
                (
                    self.state.this_tid.raw(),
                    self.state.this_tid.raw(),
                    errno.get(),
                )
            }
        };
        carrick_kernel::event_ring::rec(
            carrick_kernel::event_ring::CLONESPAWN,
            self.state.this_tid.raw(),
            completed_internal_tid,
            completed_errno,
        );
        crate::probes::mn_clone_outcome(
            completed_visible_tid,
            carrick_observability::probes::HvpatchCloneThreadPhase::Completed,
            completed_errno,
        );
        Ok(executor::ExecutorExit::Syscall)
    }

    fn leave_executor(&mut self) {
        self.state.kicker.unregister(self.state.this_tid);
        drop(self.state.guest_execution.take());
    }

    fn finish(&mut self, outcome: Result<VcpuLoopOutcome, RuntimeError>) -> executor::ExecutorExit {
        self.leave_executor();
        if self.terminal_result.replace(outcome).is_some() {
            carrick_fatal!(
                "vcpu_loop::lifecycle",
                "Duplicate terminal outcome recorded on completed thread run loop"
            );
        }
        self.phase = HvpatchProductionPhase::Complete;
        executor::ExecutorExit::Exited
    }

    fn publish_terminal_result(&mut self) {
        if self.terminal_result.is_none() && !self.terminal_settlement.is_published() {
            self.state.trace_hvpatch_thread_terminal(
                carrick_observability::probes::HvpatchThreadTerminalReason::ExternallySettledWithoutResult,
                self.phase.probe_ordinal(),
            );
        }
        self.terminal_settlement
            .publish_terminal(self.terminal_result.take());
    }

    /// Publish the terminal result of a job that lost the process-exit claim.
    ///
    /// Such a job carries no outcome of its own: another thread of the same
    /// process owns the exit, so Linux terminated this thread. That is the same
    /// `ThreadDone` the owner's member drain publishes through
    /// `publish_member`, and publishing it here keeps the job's own settlement
    /// the sole owner of its publication instead of a member list this job may
    /// already have left.
    fn publish_lost_claim_terminal_result(&mut self) -> Result<(), RuntimeError> {
        if self.phase.is_terminal_transition() {
            carrick_fatal!(
                "kernel::terminal_settlement",
                "terminal owner cannot publish a losing member completion"
            );
        }
        // Retain the exact retirement authority before withdrawing membership.
        // A malformed job reports its configuration error to its settlement
        // caller without partially tearing down the member or aborting here.
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "losing member lost exact host retirement context".to_owned(),
                )
            })?
            .retain_exact();
        self.state
            .capture_child_tid_clear()
            .unwrap_or_else(|error| {
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "losing member could not retain clear-child-tid: {error}"
                );
            });
        self.state.handoff_child_tid_clear();
        // Native terminal intent authenticates record absence, but does not
        // withdraw the host runtime member. A refused DirectLoad can arrive
        // here before this job has ever polled its normal terminal path.
        if !self.state.thread_exit_withdrawn {
            self.state
                .withdraw_persistent_terminal_owner_runtime(&self.kernel);
            self.state.thread_exit_withdrawn = true;
        }
        self.publish_host_thread_retirement(&context);
        if self.terminal_result.is_none() {
            self.terminal_result = Some(Ok(VcpuLoopOutcome::ThreadDone));
        }
        self.publish_terminal_result();
        Ok(())
    }

    pub(super) fn suspend(
        &mut self,
        suspension: HvpatchLoopSuspension,
        exit: executor::ExecutorExit,
    ) -> executor::ExecutorExit {
        self.leave_executor();
        match suspension {
            HvpatchLoopSuspension::BlockedContinuation | HvpatchLoopSuspension::VforkParent => {
                let is_stopped = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .is_some_and(|cx| cx.task().is_job_control_stopped());
                if is_stopped {
                    self.state.publish_thread_run_state(
                        carrick_kernel::run_state::RunState::Blocked,
                        'T',
                    );
                } else {
                    self.state.publish_thread_run_state(
                        carrick_kernel::run_state::RunState::Blocked,
                        'S',
                    );
                }
            }
            _ => {}
        }
        exit
    }

    fn publish_exec_replacement(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<bool, RuntimeError> {
        if let Some(replacement) = self.state.pending_exec_replacement.take() {
            control
                .publish_exec_replacement(replacement)
                .map_err(RuntimeError::Trap)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn finish_exec_suffix(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        finished: exec::FinishedPreparedExecve,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let (outcome, context, handoff) = finished.into_parts();
        let pending = PendingExecTerminal { context, handoff };
        if let Some(outcome) = outcome {
            let _ = self.state.pending_exec_replacement.take();
            return Ok(self.begin_persistent_process_terminal_from_exec(
                engine,
                PersistentTerminal::from_outcome(outcome),
                pending,
            ));
        }
        let replaced = match self.publish_exec_replacement(control) {
            Ok(replaced) => replaced,
            Err(error) => {
                let PendingExecTerminal { context, handoff } = pending;
                return Err(ProductionHvpatchPollError::from_exec_error(
                    error, context, handoff,
                ));
            }
        };

        // Successful replacement is the only non-terminal path that may
        // reopen clone admission. Every fallible operation after the close,
        // including executor replacement publication, has completed first.
        drop(pending);
        Ok(if replaced {
            self.suspend(
                HvpatchLoopSuspension::Preemption,
                executor::ExecutorExit::Preempted,
            )
        } else {
            executor::ExecutorExit::Syscall
        })
    }

    pub(super) fn supply_owner_memory(
        &mut self,
        engine: &mut E,
        request: carrick_guest_mem::MemorySupplyRequest,
    ) -> Result<Option<OwnerSupplyWait>, RuntimeError> {
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration("owner supply lost its exact Kernel context".to_owned())
            })?
            .retain_exact();
        let mut executor = self.state.guest_execution.take().ok_or_else(|| {
            RuntimeError::Configuration("owner supply lost MM executor participation".to_owned())
        })?;
        let result = super::zone::supply_owner_memory_for_executor(
            &self.kernel.dispatcher,
            &context,
            &mut executor,
            engine,
            request,
        );
        self.state.guest_execution = Some(executor);
        result
    }

    /// A fatal process obligation cancels every waiter; reserving delivery for
    /// one thread cannot grant another thread permission to resume.
    pub(super) fn finish_owner_cancellation(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
        // An immediate effect-admission refusal has not moved this operation
        // into OwnedSyscallResume yet. Release its IPC pin before native exit.
        drop(self.state.pending_ipc_owner.take());
        match cancellation {
            OwnerWaitCancellation::GroupExit => self.drive_thread_exit(engine, control, 0),
            OwnerWaitCancellation::NativeFatal => self.cancel_native_owner_wait(engine, origin),
            OwnerWaitCancellation::Carrier => self.route_outcome(
                engine,
                control,
                frame,
                DispatchOutcome::SignalDeath {
                    signum: carrick_abi::LINUX_SIGKILL,
                },
            ),
        }
    }

    pub(super) fn resume_fault_owner_ready(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        cancellation: Option<carrick_kernel::kernel::continuation::OwnerWaitCancellation>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context =
            self.state.service_kernel_context.as_ref().ok_or_else(|| {
                RuntimeError::Configuration("fault owner resume lost context".into())
            })?;
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
        match super::owner_wait::OwnerWait::new((), ()).settle(
            || {
                carrick_kernel::kernel::continuation::owner_wait_cancellation(context)
                    .or(cancellation)
            },
            |()| true,
        ) {
            super::owner_wait::Settlement::Resume(()) => {
                self.phase = HvpatchProductionPhase::Resident;
                Ok(executor::ExecutorExit::Syscall)
            }
            super::owner_wait::Settlement::Cancelled(OwnerWaitCancellation::GroupExit) => {
                self.drive_thread_exit(engine, control, 0)
            }
            super::owner_wait::Settlement::Cancelled(OwnerWaitCancellation::NativeFatal) => {
                self.cancel_native_fault_wait(engine)
            }
            super::owner_wait::Settlement::Cancelled(OwnerWaitCancellation::Carrier) => {
                let result = assemble_run_result(
                    &self.kernel,
                    128 + 9,
                    Some(carrick_abi::LINUX_SIGKILL),
                    self.traps,
                    false,
                );
                Ok(self.enter_terminal_with_outcome(
                    engine,
                    VcpuLoopOutcome::ProcessExit(Box::new(result)),
                ))
            }
            super::owner_wait::Settlement::Waiting(_) => unreachable!("fault release is ready"),
        }
    }

    pub(super) fn park_pending_owner_file_fault(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        outcome: Option<carrick_hal::OwnerFileFaultOutcome>,
    ) -> Result<Option<executor::ExecutorExit>, ProductionHvpatchPollError> {
        let Some(carrick_hal::OwnerFileFaultOutcome::PendingOwner(wait)) = outcome else {
            return Ok(None);
        };
        self.park_owner_memory_action(
            engine,
            control,
            crate::vcpu_loop::zone::OwnerMemoryAction::Fault,
            wait,
        )
        .map(Some)
    }

    pub(super) fn resume_owner_ready(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        resume: OwnedSyscallResume,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let origin = self.state.owner_wait_origin()?;
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("ready owner resume lost context".to_owned())
        })?;
        match super::owner_wait::OwnerWait::new((), resume).settle(
            || carrick_kernel::kernel::continuation::owner_wait_cancellation(context),
            |()| true,
        ) {
            super::owner_wait::Settlement::Resume(resume) => {
                let outcome = self.state.resume_owned_syscall(
                    &self.kernel,
                    engine,
                    resume,
                    control.submission.host_wait_context(),
                )?;
                self.route_outcome(engine, control, frame, outcome)
            }
            super::owner_wait::Settlement::Cancelled(cancellation) => {
                self.finish_owner_cancellation(engine, control, frame, cancellation, origin)
            }
            super::owner_wait::Settlement::Waiting(_) => Err(RuntimeError::Configuration(
                "ready owner wait did not settle".to_owned(),
            )
            .into()),
        }
    }

    fn resume_owner_physical(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        pending: OwnerPhysicalResume,
        ready_at_enrollment: bool,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        use super::owner_wait::Settlement;
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("physical owner resume lost context".to_owned())
        })?;
        let OwnerPhysicalResume {
            origin,
            frame,
            wait,
        } = pending;
        match wait.settle(
            || carrick_kernel::kernel::continuation::owner_wait_cancellation(context),
            |(wait, _)| ready_at_enrollment || wait.0.is_ready(),
        ) {
            Settlement::Cancelled(cancellation) => {
                self.finish_owner_cancellation(engine, control, frame, cancellation, origin)
            }
            Settlement::Waiting(wait) => {
                self.phase = HvpatchProductionPhase::ResumeOwnerPhysical(OwnerPhysicalResume {
                    origin,
                    frame,
                    wait,
                });
                Ok(self.suspend(
                    HvpatchLoopSuspension::BlockedContinuation,
                    executor::ExecutorExit::Blocked(
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    ),
                ))
            }
            Settlement::Resume(resume) => {
                let outcome = self.state.resume_owned_syscall(
                    &self.kernel,
                    engine,
                    resume,
                    control.submission.host_wait_context(),
                )?;
                self.route_outcome(engine, control, frame, outcome)
            }
        }
    }

    pub(super) fn route_outcome(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        outcome: DispatchOutcome,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        if let Some(park) = self.state.pending_ipc_park.take() {
            return self.ipc_park(engine, control, frame, park);
        }
        self.service_outcome(engine, control, frame, outcome)
    }

    fn service_owner_memory_action(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        action: carrick_kernel::dispatch::OwnerMemoryAction,
        resume: OwnedSyscallResume,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let mut progress = self.state.owner_read_progress;
        let resolution =
            super::owner_wait::resolve_owner_memory_action(&mut progress, action, |request| {
                self.supply_owner_memory(engine, request)
                    .map_err(ProductionHvpatchPollError::from)
            })?;
        self.state.owner_read_progress = progress;
        match resolution {
            super::owner_wait::OwnerMemoryResolution::Ready => {
                self.resume_owner_ready(engine, control, frame, resume)
            }
            super::owner_wait::OwnerMemoryResolution::ParkOwner(wait) => {
                self.owner_memory_park(engine, control, frame, wait, resume)
            }
            super::owner_wait::OwnerMemoryResolution::ParkPhysical(wait) => {
                let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration("physical owner wait lost context".to_owned())
                })?;
                let runtime = self.kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration("physical owner wait lost scheduler".to_owned())
                })?;
                let scheduler = runtime.continuation_services(context.kernel()).0;
                let (wait, ready) =
                    super::zone::enroll_owner_physical_wait(context, scheduler, wait, resume);
                // Both immediate readiness and a later scheduler wake must pass
                // the same cancellation-first gate before the syscall can retry.
                self.resume_owner_physical(
                    engine,
                    control,
                    OwnerPhysicalResume::new(self.state.owner_wait_origin()?, frame, wait),
                    ready,
                )
            }
        }
    }

    fn service_outcome(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        outcome: DispatchOutcome,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let outcome = match super::owner_wait::classify_service_contention(
            outcome,
            &mut self.state.pending_ipc_owner,
            OwnedSyscallResume::Ipc,
            || OwnedSyscallResume::CopyoutRedispatch,
            OwnedSyscallResume::from_suspended_owner,
        )? {
            super::owner_wait::ServiceContentionRoute::IpcLock(pending) => {
                return self.ipc_lock_park(engine, control, frame, pending);
            }
            super::owner_wait::ServiceContentionRoute::OwnerMemory { action, resume } => {
                return self.service_owner_memory_action(engine, control, frame, action, resume);
            }
            super::owner_wait::ServiceContentionRoute::Other(outcome) => outcome,
        };

        if carrick_kernel::kernel::continuation::is_blocking_dispatch_outcome(&outcome) {
            let _ = self.state.stash_parked_registers(engine);
            let request = self
                .state
                .syscall_completion
                .guest("blocking syscall lost its prepared completion token")?
                .syscall()
                .request;
            let exit = self.state.persistent_block_exit(
                &self.kernel,
                control.execution_lease_mut().map_err(RuntimeError::Trap)?,
                request,
                HvpatchBlockInput::Dispatch(outcome),
            )?;
            self.phase = HvpatchProductionPhase::ResumeBlocked {
                frame,
                vfork_child_pid: None,
            };
            return Ok(self.suspend(HvpatchLoopSuspension::BlockedContinuation, exit));
        }

        let outcome = match outcome {
            DispatchOutcome::ZoneFutexWait {
                queue,
                uaddr,
                object,
                value,
                bitset,
                timeout,
                index,
            } => {
                return self.zone_park(
                    engine, control, frame, queue, uaddr, object, value, bitset, timeout, index,
                );
            }
            DispatchOutcome::ZoneFutexWoken { value, woken } => {
                zone::publish_zone_handbacks(&self.kernel, &woken);
                DispatchOutcome::Returned { value }
            }
            other => other,
        };
        let outcome = self
            .state
            .owner_read_progress
            .fold_errno_with_prefix(outcome);
        Ok(match outcome {
            DispatchOutcome::Returned { value } => {
                let value = self
                    .state
                    .owner_read_progress
                    .take_and_add_return(value)
                    .map_err(RuntimeError::from)?;
                self.state.complete_returned(engine, &self.kernel, value)?;
                self.state.trace_syscall_return(self.traps, Some(value));
                // Self-directed signals (e.g. raise(SIGABRT)) posted during syscall handling must be serviced before returning to guest EL0, otherwise the thread resumes execution and runs subsequent instructions (like _exit(99)) before any asynchronous kick can arrive.
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    self.state.continuation_restart.take(),
                    self.state.reserved_signal.take(),
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::Errno { errno } => {
                let value = self.state.complete_errno(engine, &self.kernel, errno)?;
                self.state.trace_syscall_return(self.traps, Some(value));
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    self.state.continuation_restart.take(),
                    self.state.reserved_signal.take(),
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SchedulerYield => {
                self.state.complete_returned(engine, &self.kernel, 0)?;
                // Linux delivers pending signals on the return-to-user edge of
                // EVERY syscall — sched_yield included. This arm skipped the
                // service, so a thread looping on sched_yield NEVER took a
                // pending unblocked signal: musl's __synccall broadcast
                // (SIGSYNCCALL, rt signal 34) sat pending on a yield-storming
                // sibling forever and set*id hung for its full 45 s budget
                // (setidthreadchurn — kernel snapshot showed the pending
                // signal on a Running thread across ~200k yield quanta).
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(0),
                    None,
                    self.state.continuation_restart.take(),
                    self.state.reserved_signal.take(),
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                self.suspend(
                    HvpatchLoopSuspension::SchedulerYield,
                    executor::ExecutorExit::Yielded,
                )
            }
            DispatchOutcome::ThreadExit { code } => {
                self.state.retire_syscall()?;
                return self.drive_thread_exit(engine, control, code);
            }
            DispatchOutcome::Exit { code } => {
                self.state.retire_syscall()?;
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
                    &self.kernel,
                    code,
                    None,
                    self.traps,
                    false,
                )));
                self.begin_persistent_process_terminal(
                    engine,
                    PersistentTerminal::from_outcome(outcome),
                    context,
                )
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            DispatchOutcome::Execve { path, argv, env } => {
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .ok_or_else(|| {
                        RuntimeError::Configuration(
                            "persistent exec lost exact Kernel context".to_owned(),
                        )
                    })?
                    .retain_exact();
                let preparation = self.state.prepare_execve(
                    &self.kernel,
                    &context,
                    engine,
                    path,
                    argv,
                    env,
                    ExecCompletionOrigin::GuestSyscall,
                )?;
                match preparation {
                    exec::ExecvePreparation::Complete(Some(outcome)) => {
                        self.state.retire_syscall()?;
                        self.finish(Ok(outcome))
                    }
                    exec::ExecvePreparation::Complete(None) => executor::ExecutorExit::Syscall,
                    exec::ExecvePreparation::TerminalFailure(failure) => {
                        return Err(ProductionHvpatchPollError::from_exec_failure(failure));
                    }
                    exec::ExecvePreparation::Prepared(prepared) => {
                        let prepared = *prepared;
                        let owner = match self.state.begin_prepared_execve_drain(
                            &self.kernel,
                            self.completion.id(),
                            prepared,
                        ) {
                            Ok(owner) => owner,
                            Err(failure) => {
                                return Err(ProductionHvpatchPollError::from_exec_failure(failure));
                            }
                        };
                        if owner.is_ready() {
                            return self.drive_retained_memory(
                                engine,
                                control,
                                RetainedMemoryAction::ExecDrain {
                                    context,
                                    owner: Box::new(owner),
                                },
                            );
                        }
                        self.phase = HvpatchProductionPhase::ExecSiblingDrain {
                            context,
                            owner: Box::new(owner),
                        };
                        self.suspend(
                            HvpatchLoopSuspension::ExecSiblingDrain,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::ChildState,
                            ),
                        )
                    }
                }
            }
            #[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
            DispatchOutcome::Fork {
                flags,
                pidfd_out,
                clone_parent,
                parent_tid_addr,
                child_tid_addr,
                exit_signal,
                child_stack,
                vfork,
            } if engine.supports_in_process_fork() => {
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .ok_or_else(|| {
                        RuntimeError::Configuration(
                            "persistent fork lost exact Kernel context".to_owned(),
                        )
                    })?
                    .retain_exact();
                let attempt = quiesce::ProcessForkAttempt {
                    request: quiesce::ForkRequest {
                        flags,
                        pidfd_out,
                        clone_parent,
                        parent_tid_addr,
                        child_tid_addr,
                        exit_signal,
                        child_stack,
                        vfork,
                    },
                    coordinator: None,
                    external_exec: None,
                };
                #[cfg(test)]
                let prepared = if let Some(test_engine) =
                    (engine as &mut dyn std::any::Any)
                        .downcast_mut::<crate::vcpu_loop::tests::CrashCaptureTestEngine>()
                {
                    let mut ops = lifecycle::tests::FakeBackendOps {
                        owner_fork_wait: test_engine.owner_fork_wait_once.take(),
                        ..Default::default()
                    };
                    self.state.prepare_in_process_fork(
                        &self.kernel,
                        &context,
                        engine,
                        control,
                        &mut ops,
                        attempt,
                    )?
                } else {
                    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                    {
                        self.state.prepare_in_process_fork(
                            &self.kernel,
                            &context,
                            engine,
                            control,
                            &mut ProductionHvpatchProcessBackendOps,
                            attempt,
                        )?
                    }
                    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                    unreachable!(
                        "only CrashCaptureTestEngine supports in-process fork in non-macOS tests"
                    )
                };
                #[cfg(not(test))]
                let prepared = self.state.prepare_in_process_fork(
                    &self.kernel,
                    &context,
                    engine,
                    control,
                    &mut ProductionHvpatchProcessBackendOps,
                    attempt,
                )?;
                return self.complete_persistent_process_fork(
                    engine,
                    control,
                    Some(frame),
                    None,
                    prepared,
                );
            }
            DispatchOutcome::CloneThread {
                stack,
                tls,
                flags,
                parent_tid_addr,
                child_tid_addr,
                clear_child_tid_addr,
            } => {
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                let spawned = {
                    let context = self
                        .state
                        .service_kernel_context
                        .as_ref()
                        .ok_or_else(|| {
                            RuntimeError::Configuration(
                                "persistent clone-thread lost exact Kernel context".to_owned(),
                            )
                        })?
                        .retain_exact();
                    let request = HvpatchCloneThreadRequest {
                        stack,
                        tls,
                        flags,
                        parent_tid_addr,
                        child_tid_addr,
                        clear_child_tid_addr,
                    };
                    match self.spawn_persistent_hvpatch_clone_thread(
                        engine,
                        control,
                        &context,
                        request,
                        None,
                        &mut ProductionHvpatchCloneBackendOps,
                    )? {
                        PersistentHvpatchCloneAttempt::Complete(spawned) => spawned,
                        PersistentHvpatchCloneAttempt::OwnerMemory(action) => {
                            return self.service_owner_memory_action(
                                engine,
                                control,
                                frame,
                                *action,
                                OwnedSyscallResume::CopyoutRedispatch,
                            );
                        }
                        PersistentHvpatchCloneAttempt::Wait {
                            prepared,
                            subscription,
                        } => {
                            self.phase = HvpatchProductionPhase::RetryCloneThread {
                                frame,
                                request,
                                prepared,
                                _subscription: subscription,
                            };
                            return Ok(self.suspend(
                                HvpatchLoopSuspension::BlockedContinuation,
                                executor::ExecutorExit::Blocked(
                                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                                ),
                            ));
                        }
                    }
                };
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                let spawned = {
                    let _ = (
                        stack,
                        tls,
                        flags,
                        parent_tid_addr,
                        child_tid_addr,
                        clear_child_tid_addr,
                    );
                    threads::CloneThreadSpawn::Errno(crate::linux_abi::LINUX_EAGAIN)
                };
                let (completed_internal_tid, completed_visible_tid, completed_errno) = match spawned
                {
                    threads::CloneThreadSpawn::Started { internal, visible } => {
                        self.state
                            .complete_returned(engine, &self.kernel, i64::from(visible))?;
                        (internal.raw(), visible, 0)
                    }
                    threads::CloneThreadSpawn::Errno(errno) => {
                        self.state
                            .complete_returned(engine, &self.kernel, errno.guest_retval())?;
                        (
                            self.state.this_tid.raw(),
                            self.state.this_tid.raw(),
                            errno.get(),
                        )
                    }
                };
                carrick_kernel::event_ring::rec(
                    carrick_kernel::event_ring::CLONESPAWN,
                    self.state.this_tid.raw(),
                    completed_internal_tid,
                    completed_errno,
                );
                crate::probes::mn_clone_outcome(
                    completed_visible_tid,
                    carrick_observability::probes::HvpatchCloneThreadPhase::Completed,
                    completed_errno,
                );
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SignalThread {
                tid,
                signum,
                kernel_target,
            } => {
                // `tkill`/`tgkill`/`pthread_kill` at a sibling thread. This
                // existed only in the welded loop; without it the outcome fell
                // through to the catch-all below, which returns `InvalidState`
                // and hangs the guest — `xthreadsig` timed out at
                // `SignalThread { signum: 10 }`.
                let value = self.state.complete_signal_thread(
                    &self.kernel,
                    engine,
                    tid,
                    signum,
                    kernel_target,
                )?;
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    None,
                    None,
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SetMemoryModel { tso } => {
                engine
                    .set_memory_model(hardware_tso_for_debug(tso))
                    .map_err(RuntimeError::Trap)?;
                // An EL1 switch does not carry the memory model: guest EL1
                // must never run this process's threads on a vCPU it
                // switched (EL1 increment 2).
                if tso && let Some(binding) = control.binding {
                    binding.withdraw_address_space();
                }
                let value = self.state.complete_returned(engine, &self.kernel, 0)?;
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    None,
                    None,
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SigReturn => {
                // `rt_sigreturn`. This existed only in the welded loop, so on the
                // persistent path it fell through to the unlowered-outcome arm —
                // invisible until forced-exit signal service started actually
                // delivering signals, at which point every guest that RETURNED
                // from a handler produced one of these.
                let restored_sigmask = match engine.restore_from_sigframe() {
                    Ok(mask) => mask,
                    // A guest-reachable bad `rt_sigreturn` frame (bad SP, or a
                    // corrupt/forged frame) is `force_sigsegv` on Linux: kill
                    // THIS process by SIGSEGV, never abort the carrier. Mirrors
                    // the unclassified-EL0-fault path.
                    Err(TrapError::SignalDeliveryFault) => {
                        self.state.retire_syscall()?;
                        let result = assemble_run_result(
                            &self.kernel,
                            128 + 11,
                            Some(crate::linux_abi::LINUX_SIGSEGV),
                            self.traps,
                            false,
                        );
                        return Ok(self.enter_terminal_with_outcome(
                            engine,
                            VcpuLoopOutcome::ProcessExit(Box::new(result)),
                        ));
                    }
                    Err(error) => return Err(RuntimeError::Trap(error).into()),
                };
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .ok_or_else(|| {
                        RuntimeError::Configuration(
                            "sigreturn lost its exact Kernel context".to_owned(),
                        )
                    })?
                    .retain_exact();
                self.kernel.dispatcher.restore_signal_mask(
                    &context,
                    self.state.this_tid,
                    carrick_abi::SigSet::from_raw(restored_sigmask),
                );
                self.state.retire_syscall()?;
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    None,
                    None,
                    None,
                    None,
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                // The guest resumes at the just-restored user PC. Do NOT complete
                // a syscall return here: `rt_sigreturn` has no return value, and
                // on x86 the frame restores RCX as an ordinary caller-clobbered
                // register that a syscall-boundary completion would mistake for
                // the resume address.
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SharedFutexWake { target, count } => {
                let value = shared_futex_wake(
                    &self.kernel.dispatcher.shared_futex(),
                    target.location,
                    count,
                );
                self.state.complete_returned(engine, &self.kernel, value)?;
                self.state.trace_syscall_return(self.traps, Some(value));
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    self.state.continuation_restart.take(),
                    self.state.reserved_signal.take(),
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::SharedFutexRequeue {
                from,
                to,
                wake,
                requeue,
            } => {
                let value = shared_futex_requeue(
                    &self.kernel.dispatcher.shared_futex(),
                    from,
                    to,
                    wake,
                    requeue,
                );
                self.state.complete_returned(engine, &self.kernel, value)?;
                self.state.trace_syscall_return(self.traps, Some(value));
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    Some(value),
                    None,
                    self.state.continuation_restart.take(),
                    self.state.reserved_signal.take(),
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                executor::ExecutorExit::Syscall
            }
            DispatchOutcome::OwnerCancelled(cancellation) => {
                let origin = self.state.owner_wait_origin()?;
                return self.finish_owner_cancellation(
                    engine,
                    control,
                    frame,
                    cancellation,
                    origin,
                );
            }
            DispatchOutcome::SignalDeath { signum } => {
                let origin = self.state.owner_wait_origin()?;
                self.state.retire_owner_wait(origin)?;
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context during run-loop outcome servicing"))
                    .retain_exact();
                self.kernel.record_fatal_signal(FatalSignalRecord {
                    image_generation: self.state.fatal_image_generation,
                    tid: context.thread().key().tid,
                    signo: signum,
                    code: 0,
                    addr: 0,
                });
                let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
                    &self.kernel,
                    128 + signum,
                    Some(signum),
                    self.traps,
                    false,
                )));
                self.begin_persistent_process_terminal(
                    engine,
                    PersistentTerminal::from_outcome(outcome),
                    context,
                )
            }
            other => {
                tracing::error!(
                    ?other,
                    "persistent HVPatch loop reached an unlowered outcome"
                );
                executor::ExecutorExit::InvalidState
            }
        })
    }

    /// Cancel a fault at its EL0 boundary. The saved faulting CPU state owns
    /// this handoff; there is no syscall completion token to inspect or retire.
    fn cancel_native_fault_wait(
        &mut self,
        engine: &mut E,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        self.state.publish_external_ingress(&self.kernel)?;
        engine
            .cancel_native_fault_wait()
            .map_err(RuntimeError::Trap)?;
        self.phase = HvpatchProductionPhase::Resident;
        Ok(executor::ExecutorExit::Syscall)
    }

    /// A native owner selected fatal cancellation. Transfer the obligation,
    /// not a syscall result: another member may already be draining the group.
    pub(super) fn cancel_native_owner_wait(
        &mut self,
        engine: &mut E,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        if self.state.owner_wait_origin()? != origin {
            return Err(RuntimeError::Configuration(
                "owner cancellation changed completion origin".into(),
            )
            .into());
        }
        super::owner_wait::transfer_native_fatal(
            engine,
            origin,
            &mut self.state.external_signals,
            self.state.service_kernel_context.as_ref(),
            self.kernel.dispatcher.host_signal.as_ref(),
        )?;
        self.state.retire_owner_wait(origin)?;
        self.state.continuation_restart = None;
        self.phase = HvpatchProductionPhase::Resident;
        Ok(executor::ExecutorExit::Syscall)
    }

    /// The in-ring process owner's authenticated root exit ends the run with
    /// its status. It reaches this member either on its own vCPU (the trap)
    /// or through [`carrick_kernel::kernel::Task::take_native_root_exit_for`]
    /// when it crossed on an idle vCPU that had no host task loaded.
    fn enter_native_root_exit(
        &mut self,
        engine: &mut E,
        status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<executor::ExecutorExit, RuntimeError> {
        // A native root may exit without ever forwarding a syscall.
        self.state.service_kernel_context = Some(
            self.kernel
                .dispatcher
                .capture_kernel_context(self.state.linux_tid)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("capture native terminal context: {error}"))
                })?,
        );
        #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
        if let Some(context) = &self.state.service_kernel_context {
            executor::native_terminal_test_control::terminal(context.thread().key());
        }
        let (exit_code, signal) = carrick_kernel::run_result::native_terminal_exit(status)
            .ok_or_else(|| {
                RuntimeError::Configuration("native terminal status exceeds result domain".into())
            })?;
        let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
            &self.kernel,
            exit_code,
            signal,
            self.traps,
            false,
        )));
        Ok(self.enter_terminal_with_outcome(engine, outcome))
    }

    /// Route a terminal outcome produced outside `service_outcome` — a fault
    /// signal that killed the process, or a forced-exit signal service — into
    /// the persistent terminal, the same way the trap watchdog does.
    pub(super) fn enter_terminal_with_outcome(
        &mut self,
        engine: &mut E,
        outcome: VcpuLoopOutcome,
    ) -> executor::ExecutorExit {
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::service_context",
                    "ThreadRuntimeState missing service_kernel_context when entering terminal state"
                )
            })
            .retain_exact();
        self.begin_persistent_process_terminal(
            engine,
            PersistentTerminal::from_outcome(outcome),
            context,
        )
    }

    fn step_trap_watchdog<C, W>(&mut self, clock: C, max_wall: W) -> TrapWatchdog
    where
        C: FnOnce(&Instant) -> Duration,
        W: FnOnce() -> Duration,
    {
        let signal_progress = signal_progress_count();
        if signal_progress != self.seen_signal_progress {
            self.seen_signal_progress = signal_progress;
            self.budget_floor = self.traps;
            self.last_signal_progress = Instant::now();
        }
        let decision = trap_watchdog_decision(
            self.traps.saturating_sub(self.budget_floor),
            self.state.max_traps,
            || clock(&self.last_signal_progress),
            max_wall,
        );
        if decision == TrapWatchdog::ResetBudget {
            self.budget_floor = self.traps;
            self.last_signal_progress = Instant::now();
        }
        decision
    }

    /// A live owner keeps its pause port until it unloads. Park this logical
    /// job on the port's release, so the executor can save the task and run
    /// another job while the previous owner's host thread is delayed.
    fn park_for_slot_release(
        &mut self,
        slot: carrick_kernel::kernel::ExecutionSlot,
    ) -> Result<Option<executor::ExecutorExit>, ProductionHvpatchPollError> {
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("slot admission lost exact Kernel context".to_owned())
        })?;
        let runtime = self.kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("slot admission lost scheduler".to_owned())
        })?;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let pending_control_quantum = self.control_quantum()?.is_some();
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        let pending_control_quantum = false;
        let callback = registration_wake_callback(
            runtime.continuation_services(context.kernel()).0,
            context.thread().key(),
            registration_wake_uses_control(&self.phase, pending_control_quantum),
        );
        match carrick_kernel::kernel::subscribe_slot_vacancy(slot, callback) {
            carrick_kernel::kernel::SlotVacancyEnrollment::Vacant => Ok(None),
            carrick_kernel::kernel::SlotVacancyEnrollment::Waiting(subscription) => {
                self.slot_wait = Some(subscription);
                Ok(Some(self.suspend(
                    HvpatchLoopSuspension::InitialAdmission,
                    executor::ExecutorExit::Blocked(
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    ),
                )))
            }
        }
    }

    pub(super) fn poll_with_engine(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        if self.terminal_settlement.is_published()
            || matches!(self.phase, HvpatchProductionPhase::Complete)
        {
            self.phase = HvpatchProductionPhase::Complete;
            return Ok(executor::ExecutorExit::Exited);
        }
        drop(self.slot_wait.take());
        // A root exit that crossed on an idle vCPU is owed to exactly this
        // thread (`deliver_idle_root_exit`). Take it before any EL1 resume,
        // continuation or guest state: its zone record is retired, so there
        // is nothing of it left to resume.
        if !self.phase.is_terminal_transition()
            && let Some(status) = self
                .state
                .kernel_thread
                .clone()
                .or_else(|| {
                    self.state
                        .service_kernel_context
                        .as_ref()
                        .map(|context| Arc::clone(context.thread()))
                })
                .and_then(|thread| {
                    thread
                        .task()
                        .and_then(|task| task.take_native_root_exit_for(thread.key()))
                })
        {
            return Ok(self.enter_native_root_exit(engine, status)?);
        }
        // EL1 stopped mid-operation on this vCPU (a stage-1 COW fault EL1
        // took, resolved by the host): re-enter it before ANY host boundary
        // work. Admission, control quanta, quiesce and job-control suspension,
        // kernel-wake signals: each would act on a thread whose zone record
        // EL1 still holds on-CPU mid-operation, and a suspension unloads it
        // (the reload then finds the slot still holding it).
        if !engine.el1_operation_suspended() {
            if let Some(slot) = engine.mailbox_slot() {
                carrick_kernel::el1_delegation::settle_pending_host_work_for(
                    slot,
                    &self.kernel.dispatcher,
                );
            }
            if let Some(context) = self.state.service_kernel_context.as_ref() {
                self.kernel.wake_native_terminal_members(context)?;
            }
            if !self.phase.is_terminal_transition()
                && !matches!(self.phase, HvpatchProductionPhase::ResumeOwnerPhysical(_))
            {
                self.state.publish_external_ingress(&self.kernel)?;
            }
            if !self.phase.is_terminal_transition()
                && self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .is_some_and(|context| {
                        context
                            .thread()
                            .control_slot()
                            .terminal_requested(&context.lifecycle_page())
                            && carrick_el1_abi::Lifecycle::process_exit_custody(
                                &*context.lifecycle_page(),
                            )
                            .caller_reserved()
                    })
            {
                // A host-born member can be cancelled before its first EL1
                // entry. Retire the exact kernel member, then publish the
                // receipt through settle_persistent_thread_exit.
                return self.drive_thread_exit(engine, control, 0);
            }
            // Exec/exit can force a blocked vfork parent runnable solely so it can
            // retire its exact logical result. Do not resume the old continuation
            // or touch guest state after that terminal ownership transition.
            // This also precedes execution admission: the terminal owner freezes
            // sibling registration while waiting for these logical jobs to end.
            let exec_finish = thread_should_finish_for_exec_replacement(
                &self.state.registry,
                self.state.this_tid,
            );
            if !self.phase.is_terminal_transition()
                && (self.kernel.process_exiting() || exec_finish)
            {
                self.state.trace_hvpatch_thread_terminal(
                    carrick_observability::probes::HvpatchThreadTerminalReason::ExecRegistryGoneAtLoopTop,
                    i32::from(self.kernel.process_exiting()),
                );
                // This loser has no admitted execution/MM lane. Transfer
                // its intent before publishing member completion; the live
                // drain owner performs preparation and exact graph retirement.
                self.state.capture_child_tid_clear()?;
                self.state.handoff_child_tid_clear();
                if !self.state.thread_exit_withdrawn {
                    self.state
                        .withdraw_persistent_terminal_owner_runtime(&self.kernel);
                    self.state.thread_exit_withdrawn = true;
                }
                return Ok(self.finish(Ok(VcpuLoopOutcome::ThreadDone)));
            }

            if self.state.guest_execution.is_none() {
                drop(self.registration_wait.take());
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                let pending_control_quantum = self.control_quantum()?.is_some();
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                let pending_control_quantum = false;
                let registration_wake_mode =
                    registration_wake_uses_control(&self.phase, pending_control_quantum);
                let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration(
                        "persistent registration admission lost exact Kernel context".to_owned(),
                    )
                })?;
                let runtime = self.kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
                    RuntimeError::Configuration(
                        "persistent registration admission lost shared scheduler".to_owned(),
                    )
                })?;
                let scheduler = runtime.continuation_services(context.kernel()).0;
                let wake_registration = registration_wake_callback(
                    scheduler,
                    context.thread().key(),
                    registration_wake_mode,
                );
                let slot = carrick_kernel::kernel::execution_slot_for_current_thread(
                    engine.mailbox_slot(),
                )
                .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                let (participation, enrollment) = loop {
                    match carrick_kernel::dispatch::carrier_loop::enter_mm_executor_then_register(
                        &self.kernel.dispatcher,
                        self.state.kernel_thread.as_ref().map(Arc::clone),
                        Arc::clone(&self.state.kicker),
                        self.state.this_tid,
                        slot,
                        || {
                            self.state
                                .subscribe_register_vcpu(engine, Arc::clone(&wake_registration))
                        },
                    ) {
                        Ok(entered) => break entered,
                        Err(carrick_kernel::kernel::MmOccupancyError::SlotBusy { .. }) => {
                            if let Some(exit) = self.park_for_slot_release(slot)? {
                                return Ok(exit);
                            }
                        }
                        Err(error) => {
                            return Err(RuntimeError::Configuration(error.to_string()).into());
                        }
                    }
                };
                self.state.guest_execution = Some(participation);
                match enrollment {
                    carrick_hal::VcpuRegistrationEnrollment::Registered => {}
                    carrick_hal::VcpuRegistrationEnrollment::Waiting { subscription, .. } => {
                        self.registration_wait = Some(subscription);
                        return Ok(self.suspend(
                            HvpatchLoopSuspension::InitialAdmission,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            ),
                        ));
                    }
                }
            }

            // The task is loaded on this vCPU: it occupies the vCPU's execution
            // slot with its MM from here until the executor unloads it
            // (`end_residency`), even across syscall boundaries that preempt it.
            if self.state.guest_execution.is_some() {
                let slot = carrick_kernel::kernel::execution_slot_for_current_thread(
                    engine.mailbox_slot(),
                )
                .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                loop {
                    let Some(participation) = self.state.guest_execution.as_mut() else {
                        carrick_fatal!(
                            "vcpu_loop::slot_admission",
                            "MM participation vanished during slot admission"
                        );
                    };
                    let admission = participation.occupy_slot(slot);
                    match admission {
                        Ok(()) => break,
                        Err(carrick_kernel::kernel::MmOccupancyError::SlotBusy { .. }) => {
                            if let Some(exit) = self.park_for_slot_release(slot)? {
                                return Ok(exit);
                            }
                        }
                        Err(error) => {
                            return Err(RuntimeError::Configuration(error.to_string()).into());
                        }
                    }
                }
                // The first load of an address space that guest EL1 could
                // install itself publishes it (its roots, its gate following
                // this MM's fence), so EL1 can switch a vCPU running another
                // process's thread to this process's threads without an exit.
                if let Some(binding) = control.binding {
                    let Some(participation) = self.state.guest_execution.as_mut() else {
                        carrick_fatal!(
                            "vcpu_loop::slot_admission",
                            "admitted MM vanished before publication"
                        );
                    };
                    let mut owner_admission_error = None;
                    binding.publish_address_space(|lease_ttbr0| {
                        carrick_kernel::dispatch::carrier_loop::publish_leased_first_address_space(
                            &self.kernel.dispatcher,
                            participation,
                            &mut *engine,
                            lease_ttbr0,
                        )
                        .unwrap_or_else(|error| {
                            owner_admission_error = Some(error);
                            None
                        })
                    });
                    if let Some(error) = owner_admission_error {
                        return Err(RuntimeError::Configuration(format!(
                            "published MM owner admission: {error}"
                        ))
                        .into());
                    }
                }
            }

            self.state
                .publish_thread_run_state(carrick_kernel::run_state::RunState::Running, 'R');

            // A control exec is a peer-root operation, not completion of the
            // init's blocked syscall. Service it at this scheduler safe point
            // before ResumeBlocked consumes and re-parks the continuation. The
            // typed token survives a fork retry and restores the exact frame and
            // vfork identity after publication.
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if let Some(quantum) = self.control_quantum()?
                && let Some(deferred_resume_blocked) =
                    DeferredResumeBlocked::capture(&self.phase, quantum.blocked_reason)
            {
                if let Some(work) = self.kernel.try_take_control_exec() {
                    return self.begin_control_exec_fork(
                        engine,
                        control,
                        work,
                        Some(deferred_resume_blocked),
                    );
                }
                // Admission may have been cancelled before the owner claimed it.
                // Consume only the control edge and put the untouched continuation
                // back; never turn this into guest readiness.
                return self.finish_control_quantum(engine, control, Some(deferred_resume_blocked));
            }

            self.refresh_zone_key(control);
            let phase = std::mem::replace(&mut self.phase, HvpatchProductionPhase::Resident);
            match phase {
                HvpatchProductionPhase::ResumeZone => return self.resume_zone(engine, control),
                HvpatchProductionPhase::ResumeOwnerZone {
                    frame,
                    resume,
                    origin,
                } => {
                    return self.resume_owner_zone(engine, control, frame, resume, origin);
                }
                HvpatchProductionPhase::ResumeOwnerPhysical(pending) => {
                    return self.resume_owner_physical(engine, control, pending, false);
                }
                HvpatchProductionPhase::ResumeFaultOwner { wait } => {
                    let result = self.consume_fault_owner_zone(control)?;
                    use carrick_kernel::kernel::continuation::{
                        ContinuationCompletion, OwnerWaitCancellation,
                    };
                    let cancellation = match result.completion {
                        ContinuationCompletion::OwnerCancelled(cancellation) => Some(cancellation),
                        _ if result.reserved_signal().is_some_and(|signal| {
                            signal.signum() == carrick_abi::LINUX_SIGKILL
                        }) =>
                        {
                            Some(OwnerWaitCancellation::Carrier)
                        }
                        _ => None,
                    };
                    drop(result);
                    let retired = self.fault_wait_receipt_cancelled(wait);
                    let cancellation =
                        cancellation.or(retired.then_some(OwnerWaitCancellation::GroupExit));
                    return self.resume_fault_owner_ready(engine, control, cancellation);
                }
                HvpatchProductionPhase::ResumeFaultPhysical {
                    wait,
                    _subscription,
                } => {
                    if !wait.0.is_ready() {
                        self.phase = HvpatchProductionPhase::ResumeFaultPhysical {
                            wait,
                            _subscription,
                        };
                        return Ok(self.suspend(
                            HvpatchLoopSuspension::BlockedContinuation,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            ),
                        ));
                    }
                    drop(_subscription);
                    return Ok(executor::ExecutorExit::Syscall);
                }
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                HvpatchProductionPhase::BootstrapProcessChild(bootstrap) => {
                    if let ProcessChildBootstrapReady::ChildTid { address, tid } =
                        bootstrap_hvpatch_process_child(
                            &self.kernel,
                            &mut self.state,
                            engine,
                            bootstrap,
                        )?
                    {
                        let context = self
                            .state
                            .service_kernel_context
                            .as_ref()
                            .ok_or_else(|| {
                                RuntimeError::Configuration("child bootstrap lost context".into())
                            })?
                            .retain_exact();
                        return self.drive_retained_memory(
                            engine,
                            control,
                            RetainedMemoryAction::ChildTid {
                                context,
                                address,
                                tid,
                            },
                        );
                    }
                    if let Some(work) = self.kernel.take_external_exec_work() {
                        self.external_exec = Some(work);
                        return self.start_external_exec(engine, control);
                    }
                }
                HvpatchProductionPhase::BootstrapThreadChild => {
                    self.state
                        .complete_precompleted_child(&self.kernel.reporter, 0)?;
                }
                HvpatchProductionPhase::ResumeForkQuiesce { _subscription } => {
                    drop(_subscription);
                }
                HvpatchProductionPhase::ResumeJobControlStop { _subscription } => {
                    drop(_subscription);
                    let context = match self.state.service_kernel_context.as_ref() {
                        Some(context) => context.retain_exact(),
                        None => self
                            .kernel
                            .dispatcher
                            .capture_kernel_context(self.state.linux_tid)
                            .map_err(|error| {
                                RuntimeError::Configuration(format!(
                                    "resume from job control stop lost Kernel context: {error}"
                                ))
                            })?,
                    };
                    self.state.service_kernel_context = Some(context.retain_exact());
                    if let Some(outcome) = service_signals_threaded(
                        &self.kernel,
                        &context,
                        engine,
                        self.state.this_tid,
                        self.state.fatal_image_generation,
                        None,
                        None,
                        None,
                        None,
                        self.traps,
                    )? {
                        return Ok(self.enter_terminal_with_outcome(engine, outcome));
                    }
                }
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                HvpatchProductionPhase::RetryProcessFork {
                    frame,
                    request,
                    coordinator,
                    external_exec,
                    deferred_resume_blocked,
                    _subscription,
                } => {
                    drop(_subscription);
                    let context = self
                        .state
                        .service_kernel_context
                        .as_ref()
                        .ok_or_else(|| {
                            RuntimeError::Configuration(
                                "persistent fork retry lost exact Kernel context".to_owned(),
                            )
                        })?
                        .retain_exact();
                    let prepared = self.state.prepare_in_process_fork(
                        &self.kernel,
                        &context,
                        engine,
                        control,
                        &mut ProductionHvpatchProcessBackendOps,
                        quiesce::ProcessForkAttempt {
                            request,
                            coordinator,
                            external_exec,
                        },
                    )?;
                    return self.complete_persistent_process_fork(
                        engine,
                        control,
                        frame,
                        deferred_resume_blocked,
                        prepared,
                    );
                }
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                HvpatchProductionPhase::RetryCloneThread {
                    frame,
                    request,
                    prepared,
                    _subscription,
                } => {
                    drop(_subscription);
                    let context = self
                        .state
                        .service_kernel_context
                        .as_ref()
                        .ok_or_else(|| {
                            RuntimeError::Configuration(
                                "persistent clone retry lost exact Kernel context".to_owned(),
                            )
                        })?
                        .retain_exact();
                    return match self.spawn_persistent_hvpatch_clone_thread(
                        engine,
                        control,
                        &context,
                        request,
                        prepared,
                        &mut ProductionHvpatchCloneBackendOps,
                    )? {
                        PersistentHvpatchCloneAttempt::Complete(spawned) => {
                            Ok(self.complete_persistent_hvpatch_clone(engine, spawned)?)
                        }
                        PersistentHvpatchCloneAttempt::OwnerMemory(action) => self
                            .service_owner_memory_action(
                                engine,
                                control,
                                frame,
                                *action,
                                OwnedSyscallResume::CopyoutRedispatch,
                            ),
                        PersistentHvpatchCloneAttempt::Wait {
                            prepared,
                            subscription,
                        } => {
                            self.phase = HvpatchProductionPhase::RetryCloneThread {
                                frame,
                                request,
                                prepared,
                                _subscription: subscription,
                            };
                            Ok(self.suspend(
                                HvpatchLoopSuspension::BlockedContinuation,
                                executor::ExecutorExit::Blocked(
                                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                                ),
                            ))
                        }
                    };
                }
                HvpatchProductionPhase::RetryThreadExit { code } => {
                    self.state.thread_exit_retry_subscription = None;
                    return self.drive_thread_exit(engine, control, code);
                }
                HvpatchProductionPhase::RetainedMemoryRetry { action } => {
                    self.state.thread_exit_retry_subscription = None;
                    return self.drive_retained_memory(engine, control, *action);
                }
                HvpatchProductionPhase::EnrollRetainedMemory { action, wait } => {
                    return self.wait_for_retained_memory(engine, control, *action, wait);
                }
                HvpatchProductionPhase::ResumeRetainedOwner { action } => {
                    self.phase = HvpatchProductionPhase::RetainedMemoryRetry { action };
                    let result = self.consume_owner_zone(control)?;
                    if !matches!(result.completion, carrick_kernel::kernel::continuation::ContinuationCompletion::ResumeRetainedMemory) {
                        return Err(RuntimeError::Configuration("clear-child-tid resumed as a syscall".to_owned()).into());
                    }
                    let action = self.take_retained_memory_action()?;
                    return self.drive_retained_memory(engine, control, action);
                }
                HvpatchProductionPhase::ResumeRetainedPhysical {
                    action,
                    wait,
                    _subscription,
                } => {
                    if !wait.0.is_ready() {
                        self.phase = HvpatchProductionPhase::ResumeRetainedPhysical {
                            action,
                            wait,
                            _subscription,
                        };
                        return Ok(self.suspend(
                            HvpatchLoopSuspension::BlockedContinuation,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            ),
                        ));
                    }
                    drop(_subscription);
                    return self.drive_retained_memory(engine, control, *action);
                }
                HvpatchProductionPhase::ResumeBlocked {
                    frame,
                    vfork_child_pid,
                } => {
                    let resumed = self.state.resume_persistent_continuation(
                        &self.kernel,
                        engine,
                        control.execution_lease_mut().map_err(RuntimeError::Trap)?,
                    )?;
                    let outcome = match (vfork_child_pid, resumed) {
                        (Some(child_pid), resumed) => {
                            executor::carrier::forward::settle_vfork_release(
                                resumed,
                                child_pid,
                                &self.kernel.dispatcher,
                                self.state.service_kernel_context.as_ref(),
                                engine,
                            )?
                        }
                        (None, Some(outcome)) => outcome,
                        (None, None) => self.state.redispatch_threaded_syscall(
                            &self.kernel,
                            engine,
                            control.submission.host_wait_context(),
                        )?,
                    };
                    return self.route_outcome(engine, control, frame, outcome);
                }
                HvpatchProductionPhase::ExecSiblingDrain { context, owner } => {
                    if !owner.is_ready() {
                        self.phase = HvpatchProductionPhase::ExecSiblingDrain { context, owner };
                        return Ok(self.suspend(
                            HvpatchLoopSuspension::ExecSiblingDrain,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::ChildState,
                            ),
                        ));
                    }
                    return self.drive_retained_memory(
                        engine,
                        control,
                        RetainedMemoryAction::ExecDrain { context, owner },
                    );
                }
                HvpatchProductionPhase::TerminalProcessDrain {
                    terminal,
                    context,
                    drain,
                } => {
                    if !drain.is_ready() {
                        self.phase = HvpatchProductionPhase::TerminalProcessDrain {
                            terminal,
                            context,
                            drain,
                        };
                        return Ok(self.suspend(
                            HvpatchLoopSuspension::TerminalSiblingDrain,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::ChildState,
                            ),
                        ));
                    }
                    let completions = self
                        .state
                        .finish_persistent_sibling_drain(&self.completion)?;
                    self.kernel
                        .process_physical_retirement
                        .publish(completions)?;
                    return self.drive_retained_memory(
                        engine,
                        control,
                        RetainedMemoryAction::ProcessFinish { context, terminal },
                    );
                }
                HvpatchProductionPhase::TerminalClaimRetry {
                    terminal,
                    context,
                    _subscription,
                } => {
                    drop(_subscription);
                    return Ok(self.begin_persistent_process_terminal(engine, terminal, context));
                }
                HvpatchProductionPhase::TerminalRetireRetry {
                    terminal,
                    context,
                    _subscription,
                } => {
                    drop(_subscription);
                    return self.drive_retained_memory(
                        engine,
                        control,
                        RetainedMemoryAction::ProcessFinish { context, terminal },
                    );
                }
                HvpatchProductionPhase::Resident => {}
                HvpatchProductionPhase::Complete => return Ok(executor::ExecutorExit::Exited),
            }

            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if self.control_quantum()?.is_some() {
                if let Some(work) = self.kernel.try_take_control_exec() {
                    return self.begin_control_exec_fork(engine, control, work, None);
                }
                return self.finish_control_quantum(engine, control, None);
            }

            if let Some(exit) = self.suspend_for_process_quiesce(engine, control)? {
                return Ok(exit);
            }

            if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                return Ok(exit);
            }

            if control.need_resched() {
                return Ok(self.suspend(
                    HvpatchLoopSuspension::Preemption,
                    executor::ExecutorExit::Preempted,
                ));
            }
            match self.step_trap_watchdog(Instant::elapsed, trap_watchdog_wall_window) {
                TrapWatchdog::KeepRunning | TrapWatchdog::ResetBudget => {}
                TrapWatchdog::Trip => {
                    let context = self
                        .state
                        .service_kernel_context
                        .as_ref()
                        .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context on trap limit outcome assembly"))
                        .retain_exact();
                    let outcome = VcpuLoopOutcome::TrapLimit(Box::new(assemble_run_result(
                        &self.kernel,
                        -1,
                        None,
                        self.state.max_traps,
                        true,
                    )));
                    return Ok(self.begin_persistent_process_terminal(
                        engine,
                        PersistentTerminal::from_outcome(outcome),
                        context,
                    ));
                }
            }
            self.traps = self.traps.saturating_add(1);
            let pt_quiesce = self.kernel.pt_quiesce();
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            let entered_guest = quiesce::enter_hvpatch_guest_or_service_invalidation(
                &self.state.in_guest,
                &pt_quiesce,
                engine,
                control,
            )?;
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            let entered_guest = quiesce::enter_guest_or_park(&self.state.in_guest, &pt_quiesce);
            if !entered_guest {
                return Ok(executor::ExecutorExit::Syscall);
            }
            // Close the publication-vs-entry race for kernel-originated wakes. The
            // participant first publishes `in_guest`, then checks debt belonging to
            // this exact registration enrollment. A publication after the prior
            // host-side signal check therefore either observes us in guest and
            // kicks, or is observed here before the engine can enter.
            if let Some(debt) = self.state.kicker.kernel_wake_debt_for(self.state.this_tid) {
                self.state.in_guest.leave_guest();
                // At EL0 this is a kick-style interruption and the live PC/PSTATE
                // are authoritative. At EL1 the engine is parked in Carrick's
                // syscall/ERET trampoline, so treating that PC as guest code would
                // corrupt the in-flight return; use the syscall-boundary ELR/SPSR
                // path instead. This is the same invariant enforced inside HVF's
                // run-until-syscall kick handling.
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                let interrupted_pc = if carrick_hal::ExecLevel::from_pstate(
                    engine
                        .get_reg(carrick_hal::Reg::Pstate)
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?,
                )
                .is_guest()
                {
                    Some(engine.current_pc()?)
                } else {
                    None
                };
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                let interrupted_pc = Some(engine.current_pc()?);
                let signal_context = self
                    .kernel
                    .dispatcher
                    .capture_kernel_context(self.state.linux_tid)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "capture kernel-wake signal context: {error}"
                        ))
                    })?;
                let outcome = service_signals_threaded(
                    &self.kernel,
                    &signal_context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    None,
                    interrupted_pc,
                    None,
                    None,
                    self.traps,
                )?;
                self.state
                    .kicker
                    .acknowledge_kernel_wake_debt(self.state.this_tid, debt);
                if let Some(outcome) = outcome {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                return Ok(executor::ExecutorExit::Syscall);
            }
        }
        if let Some(thread) = self.state.kernel_thread.as_ref()
            && let carrick_kernel::dispatch::carrier_loop::PendingNativeFault::DefaultTermination {
                signum,
                si_code,
                si_addr,
            } = carrick_kernel::dispatch::carrier_loop::settle_pending_native_synchronous_fault(
                thread.control_slot(),
                engine,
            )?
        {
            let context = self
                .kernel
                .dispatcher
                .capture_kernel_context(self.state.linux_tid)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("capture native fault context: {error}"))
                })?;
            if let Some(outcome) = super::signal::deliver_fault_signal(
                &self.kernel,
                &context,
                engine,
                self.state.this_tid,
                self.state.fatal_image_generation,
                super::signal::FaultSignal {
                    signum,
                    si_code,
                    si_addr,
                    interrupted_pc: None,
                },
                self.traps,
            )? {
                return Ok(self.enter_terminal_with_outcome(engine, outcome));
            }
        }
        self.state
            .publish_thread_run_state(carrick_kernel::run_state::RunState::Running, 'R');
        if let Some(thread) = self.state.kernel_thread.as_ref() {
            thread.begin_guest_run();
        }
        // Other vCPUs' EL1 may queue threads on this slot only while its
        // vCPU is in the guest; the exit closes that before the slot is
        // settled below.
        let zone_slot = zone::zone_slot(engine);
        let next = zone::run_guest(self.state.kernel_thread.as_deref(), zone_slot, || {
            engine.next_syscall()
        });
        if let Some(thread) = self.state.kernel_thread.as_ref() {
            thread.charge_user_ns(engine.take_guest_run_receipt_ns());
        }
        self.state.in_guest.leave_guest();
        // EL1 may have switched this vCPU to another thread of the process
        // (a futex handoff in the guest): settle that before the exit is
        // used. A stage-1 COW fault stopped EL1 code mid-operation; it is
        // resolved and re-entered without a thread boundary.
        let zone_exit = match &next {
            Ok(Some(_)) => Some(zone::ZoneExit::Syscall { completed: false }),
            Ok(None) => Some(zone::ZoneExit::El0),
            Err(TrapError::EL0Fault { .. }) => Some(zone::ZoneExit::El0Fault),
            _ => None,
        };
        // Native exit_group can park its owner waiting for host-owned members.
        // Dispatch their control wakes before reconciling that park; otherwise
        // the owner and an EL0 spinner wait for one another indefinitely.
        if zone_exit.is_some()
            && let Some(context) = self.state.service_kernel_context.as_ref()
        {
            self.kernel.wake_native_terminal_members(context)?;
        }
        if let Some(zone_exit) = zone_exit
            && let Some(exit) = self.reconcile_zone_exit(engine, control, zone_exit)?
        {
            return Ok(exit);
        }
        // Every guest boundary that is NOT a syscall arrives here: a forced exit
        // with no pending syscall, a stage-1 COW fault, and — the one that
        // matters most — a synchronous EL0 fault. This handling used to live
        // ONLY in the welded `run_vcpu_until_exit_inner`, which
        // `launch_vcpu_until_exit` made unreachable at its first statement, so
        // the persistent executor turned every guest fault into a runtime error
        // and killed the process instead of delivering SIGSEGV/SIGBUS/SIGTRAP.
        // `ExecutorExit::Syscall` is this loop's "poll me again", i.e. the
        // welded loop's `continue`.
        let frame = match next {
            Ok(Some(frame)) => frame,
            Err(TrapError::NativeRootExit { status, .. }) => {
                return Ok(self.enter_native_root_exit(engine, status)?);
            }
            Ok(None) => {
                if let Some(slot) = engine.mailbox_slot() {
                    let _ = carrick_kernel::el1_delegation::settle_el1_boundary_for(
                        slot,
                        &self.kernel.dispatcher,
                    );
                }
                // The vCPU was forced out of the guest by a cross-thread kick
                // (hv_vcpus_exit) with no syscall pending — deliver a signal at
                // the interrupted PC, then resume.
                let pc = engine.current_pc()?;
                let signal_context = self
                    .kernel
                    .dispatcher
                    .capture_kernel_context(self.state.linux_tid)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "capture forced-exit signal context: {error}"
                        ))
                    })?;
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &signal_context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    None,
                    Some(pc),
                    None,
                    None,
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                if let Some(exit) = self.suspend_for_process_quiesce(engine, control)? {
                    return Ok(exit);
                }
                if let Some(exit) = self.suspend_for_job_control(engine, control)? {
                    return Ok(exit);
                }
                return Ok(executor::ExecutorExit::Syscall);
            }
            Err(TrapError::Stage1CowFault {
                syndrome,
                far,
                elr,
                spsr,
            }) => {
                // The one exit EL1 takes from inside its image that reaches
                // the runtime (`carrick_vmm_hvf` `el1_image_exit`): an EL1
                // user copy's write to a copy-on-write page. User copies never
                // run under a reservation root guard; one that did would leave
                // every host venue waiting on that root (holding the MM's
                // `MemState`) behind host code this thread is about to run.
                if let Some(slot) = engine.mailbox_slot()
                    && let Some(root) = carrick_el1::memory::reservations::shared_host()
                        .and_then(|roots| roots.el1_slot_holding(slot as u32))
                {
                    carrick_fatal!(
                        "vcpu_loop::el1_cow_fault",
                        "EL1 took a copy-on-write fault while holding reservation root {root}: slot={slot} far={far:#x} elr={elr:#x}"
                    );
                }
                self.check_own_space_at_el1_fault(engine)?;
                // The engine's single COW resolver emits the exact TTBR +
                // descriptor pair immediately before its typed trigger. Do not
                // duplicate that pair here: the structural consumer joins and
                // consumes one sequence per attempted fault.
                if let carrick_hal::CowFaultResolution::Resolved {
                    translation,
                    arm_generation,
                } = engine.resolve_frame_cow_fault(syndrome, far)?
                {
                    self.state
                        .note_cow_resolution(far, syndrome, translation, arm_generation)?;
                    // EL1 stopped mid-operation and its slot's zone state is
                    // that operation's: re-enter now, never a preemption
                    // point (a reload found the slot still holding it).
                    return Ok(executor::ExecutorExit::ResumeEl1);
                }
                return Err(RuntimeError::Trap(TrapError::GuestAtEl1 {
                    esr_el1: syndrome,
                    elr_el1: elr,
                    far_el1: far,
                    spsr_el1: spsr,
                })
                .into());
            }
            Err(TrapError::EL0Fault {
                syndrome,
                elr,
                far,
                from_el0_direct,
                ..
            }) => {
                let fault_access = signal::el0_fault_access(syndrome);
                if let carrick_hal::CowFaultResolution::Resolved {
                    translation,
                    arm_generation,
                } = self.resolve_el0_frame_cow_fault(engine, syndrome, far)?
                {
                    if let Some(mm_key) = self.state.zone_mm {
                        signal::cancel_frame_grant_request(
                            engine.mailbox_slot(),
                            mm_key,
                            far,
                            fault_access,
                        );
                    }
                    self.state
                        .note_cow_resolution(far, syndrome, translation, arm_generation)?;
                    return Ok(executor::ExecutorExit::Syscall);
                }
                // The fault probes are load-bearing instruments, not debug
                // spam: `carrick trace` profiles and `scripts/dtrace/*.d` join
                // on them, and a probe that never fires reads as "the fault did
                // not happen". They were part of this handling before it was
                // ported off the welded loop and stay part of it.
                // Both probes take their arguments LAZILY: the instruction
                // fetch (a guest read, two heap allocations) and the register
                // reads run only when a D script is attached. This branch is
                // taken on every data abort, so eager decoding here was a
                // per-fault allocation on the happy path.
                crate::probes::vcpu_fault_regs_with(|| {
                    let instruction = engine
                        .read_bytes(elr, 4)
                        .ok()
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(u32::from_le_bytes);
                    let (base_register, base_value) = instruction.map_or((u32::MAX, 0), |word| {
                        let index = (word >> 5) & 0x1f;
                        let value = (index < 31)
                            .then(|| engine.get_reg(carrick_hal::Reg::X(index)).ok())
                            .flatten()
                            .unwrap_or(0);
                        (index, value)
                    });
                    (
                        syndrome,
                        elr,
                        far,
                        instruction.map_or(u64::MAX, u64::from),
                        base_register,
                        base_value,
                    )
                });
                crate::probes::vcpu_fault_gprs_with(|| {
                    let x = |n: u32| engine.get_reg(carrick_hal::Reg::X(n)).unwrap_or(0);
                    (x(0), x(1), x(2), x(3), x(4), x(5))
                });
                // Same lazy-argument contract as the two probes above, and for
                // the same reason: the stage-1 walk is a `TTBR0_EL1` sysreg
                // read, a backend lookup for the table root and four
                // descriptor reads, and it was running on EVERY data abort to
                // feed two probes that are a no-op with no D script attached.
                crate::probes::pt_fault_with(far, || engine.diagnostic_fault_page_tables(far));
                if let Some(next_page) = (far & !0xfff_u64).checked_add(4096) {
                    crate::probes::pt_fault_next_with(next_page, || {
                        engine
                            .diagnostic_fault_page_tables(next_page)
                            .map(|(_, descriptors)| descriptors)
                    });
                }
                if let Some(process) = self.kernel.hvpatch_process.as_ref() {
                    process.trace_fault(syndrome, elr, far, self.state.this_tid);
                }
                // A synchronous guest EL0 fault (nil deref, bad access, BRK,
                // single-step). Lower the raw aarch64 ESR to the ISA-neutral
                // (signum, si_code, fault_addr) triple — covering BOTH the abort
                // classes (SIGSEGV/SIGBUS) AND the debug classes (BRK /
                // single-step → SIGTRAP) — then deliver via the shared
                // GuestFault path. `from_el0_direct` selects whether the sigframe
                // records the faulting PC as the resume target.
                let Some((signum, si_code, si_addr)) = lower_el0_fault(syndrome, elr, far) else {
                    // Unclassified EL0 fault: Linux forces the default action
                    // (terminate by SIGSEGV).
                    self.kernel.record_fatal_signal(FatalSignalRecord {
                        image_generation: self.state.fatal_image_generation,
                        tid: self.state.linux_tid,
                        signo: crate::linux_abi::LINUX_SIGSEGV,
                        code: 0,
                        addr: far,
                    });
                    let result = assemble_run_result(
                        &self.kernel,
                        128 + 11,
                        Some(crate::linux_abi::LINUX_SIGSEGV),
                        self.traps,
                        false,
                    );
                    return Ok(self.enter_terminal_with_outcome(
                        engine,
                        VcpuLoopOutcome::ProcessExit(Box::new(result)),
                    ));
                };
                let owner_file_fault = match self.state.zone_mm {
                    Some(mm_key) => {
                        signal::resolve_owner_file_fault(engine, mm_key, si_addr, fault_access)
                            .map_err(RuntimeError::Trap)?
                    }
                    None => None,
                };
                if let Some(exit) =
                    self.park_pending_owner_file_fault(engine, control, owner_file_fault.clone())?
                {
                    return Ok(exit);
                }
                if let Some(carrick_hal::OwnerFileFaultOutcome::Pending(wait)) = &owner_file_fault {
                    let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                        RuntimeError::Configuration("physical fault wait lost context".to_owned())
                    })?;
                    let runtime = self.kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
                        RuntimeError::Configuration("physical fault wait lost scheduler".to_owned())
                    })?;
                    let scheduler = runtime.continuation_services(context.kernel()).0;
                    let wake = registration_wake_callback(scheduler, context.thread().key(), false);
                    let (subscription, ready) = wait.0.enroll(wake);
                    if ready || wait.0.is_ready() {
                        return Ok(executor::ExecutorExit::Syscall);
                    }
                    self.phase = HvpatchProductionPhase::ResumeFaultPhysical {
                        wait: wait.clone(),
                        _subscription: subscription,
                    };
                    return Ok(self.suspend(
                        HvpatchLoopSuspension::BlockedContinuation,
                        executor::ExecutorExit::Blocked(
                            carrick_kernel::kernel::objects::BlockedReason::HostWait,
                        ),
                    ));
                }
                if owner_file_fault == Some(carrick_hal::OwnerFileFaultOutcome::Resolved) {
                    return Ok(executor::ExecutorExit::Syscall);
                }
                let (signum, si_code) =
                    if owner_file_fault == Some(carrick_hal::OwnerFileFaultOutcome::BusFault) {
                        (
                            crate::linux_abi::LINUX_SIGBUS,
                            carrick_abi::LINUX_BUS_ADRERR,
                        )
                    } else {
                        (signum, si_code)
                    };
                let interrupted_pc = from_el0_direct.then_some(elr);
                let faulting_tid = self.state.linux_tid;
                let requires_mm_mutation =
                    self.kernel.dispatcher.fault_requires_mm_mutation(si_addr);
                if owner_file_fault.is_none() && requires_mm_mutation {
                    let resolved =
                        self.state
                            .with_mm_mutation_authority(&self.kernel, |mutation| {
                                signal::resolve_mutating_fault(
                                    &self.kernel.dispatcher,
                                    engine,
                                    si_addr,
                                    fault_access,
                                    signal::el0_fault_kind(syndrome),
                                    faulting_tid,
                                    mutation,
                                )
                            })??;
                    match resolved {
                        Ok(true) => return Ok(executor::ExecutorExit::Syscall),
                        Ok(false) => {}
                        Err(busy) => {
                            return self.park_owner_memory_action(
                                engine,
                                control,
                                super::zone::OwnerMemoryAction::Fault,
                                busy,
                            );
                        }
                    }
                }
                if let Some(mm_key) = self.state.zone_mm {
                    signal::cancel_frame_grant_request(
                        engine.mailbox_slot(),
                        mm_key,
                        si_addr,
                        fault_access,
                    );
                }
                // Captured only now: a first touch resolved above never
                // delivers a signal, and this capture is an `RwLock` read plus
                // a kernel-graph snapshot that only `deliver_fault_signal`
                // consumes. Hoisting it out of the resolved path takes it off
                // the hot arm of every anonymous first-touch fault.
                let fault_context = self
                    .kernel
                    .dispatcher
                    .capture_kernel_context(self.state.linux_tid)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "capture synchronous-fault signal context: {error}"
                        ))
                    })?;
                // Post-mortem record of the delivery decision: the live
                // stage-1 walk and the frame-grant mailbox census are read
                // here, off the resolved-fault hot path, with no allocation
                // or lock. `carrick eventring` decodes it from a core.
                let (classified_signum, classified_si_code) = if owner_file_fault.is_none() {
                    carrick_kernel::dispatch::carrier_loop::classify_synchronous_fault(
                        &*engine,
                        &self.kernel.dispatcher,
                        signum,
                        si_code,
                        si_addr,
                    )
                } else {
                    (signum, si_code)
                };
                let fault_record = carrick_kernel::event_ring::FaultSignalRecord {
                    tid: faulting_tid.raw(),
                    mm_key: self.state.zone_mm,
                    signum: classified_signum,
                    si_code: classified_si_code,
                    fault_address: si_addr,
                    esr: syndrome,
                    pc: elr,
                    requires_mm_mutation,
                    from_el0_direct,
                    access: signal::ring_access(fault_access),
                    walk: signal::ring_stage1_walk(&*engine, far, fault_access),
                };
                carrick_kernel::event_ring::rec_fault_signal(
                    &fault_record,
                    engine.mailbox_slot(),
                    signal::busy_frame_grant_mailboxes(),
                );
                signal::abort_on_guest_fault_signal_if_armed(&fault_record);
                if let Some(outcome) = deliver_fault_signal(
                    &self.kernel,
                    &fault_context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    signal::FaultSignal {
                        signum,
                        si_code,
                        si_addr,
                        interrupted_pc,
                    },
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                return Ok(executor::ExecutorExit::Syscall);
            }
            Err(TrapError::GuestFault {
                signum,
                si_code,
                fault_addr,
            }) => {
                // The ISA-neutral structured fault path: an x86 backend emits
                // this directly (fault_addr = CR2). The backend restores the
                // interrupted user context before surfacing the fault, so the
                // live PC is the faulting instruction.
                let fault_pc = engine.current_pc()?;
                let interrupted_pc = Some(fault_pc);
                let faulting_tid = self.state.linux_tid;
                let requires_mm_mutation = self
                    .kernel
                    .dispatcher
                    .fault_requires_mm_mutation(fault_addr);
                if requires_mm_mutation {
                    let resolved =
                        self.state
                            .with_mm_mutation_authority(&self.kernel, |mutation| {
                                signal::resolve_mutating_fault(
                                    &self.kernel.dispatcher,
                                    engine,
                                    fault_addr,
                                    None,
                                    None,
                                    faulting_tid,
                                    mutation,
                                )
                            })??;
                    match resolved {
                        Ok(true) => return Ok(executor::ExecutorExit::Syscall),
                        Ok(false) => {}
                        Err(busy) => {
                            return self.park_owner_memory_action(
                                engine,
                                control,
                                super::zone::OwnerMemoryAction::Fault,
                                busy,
                            );
                        }
                    }
                }
                // Same hoist as the aarch64 arm above: only the delivered
                // path needs the captured kernel context.
                let fault_context = self
                    .kernel
                    .dispatcher
                    .capture_kernel_context(self.state.linux_tid)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "capture guest-fault signal context: {error}"
                        ))
                    })?;
                // Same post-mortem record as the aarch64 arm; the ISA-neutral
                // triple carries no syndrome and no decodable access.
                let (classified_signum, classified_si_code) =
                    carrick_kernel::dispatch::carrier_loop::classify_synchronous_fault(
                        &*engine,
                        &self.kernel.dispatcher,
                        signum,
                        si_code,
                        fault_addr,
                    );
                let fault_record = carrick_kernel::event_ring::FaultSignalRecord {
                    tid: faulting_tid.raw(),
                    mm_key: self.state.zone_mm,
                    signum: classified_signum,
                    si_code: classified_si_code,
                    fault_address: fault_addr,
                    esr: 0,
                    pc: fault_pc,
                    requires_mm_mutation,
                    from_el0_direct: false,
                    access: carrick_kernel::event_ring::RingAccess::Unknown,
                    walk: None,
                };
                carrick_kernel::event_ring::rec_fault_signal(
                    &fault_record,
                    engine.mailbox_slot(),
                    signal::busy_frame_grant_mailboxes(),
                );
                signal::abort_on_guest_fault_signal_if_armed(&fault_record);
                if let Some(outcome) = deliver_fault_signal(
                    &self.kernel,
                    &fault_context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    signal::FaultSignal {
                        signum,
                        si_code,
                        si_addr: fault_addr,
                        interrupted_pc,
                    },
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                return Ok(executor::ExecutorExit::Syscall);
            }
            Err(error) => return Err(RuntimeError::Trap(error).into()),
        };
        self.state.trace_syscall(self.traps, frame);
        let outcome = self.state.service_threaded_syscall(
            &self.kernel,
            engine,
            frame,
            control.submission.host_wait_context(),
        )?;
        if let Some(park) = self.state.pending_ipc_park.take() {
            return self.ipc_park(engine, control, frame, park);
        }
        if core::mem::take(&mut self.state.pending_rerun_after_work) {
            return Ok(executor::ExecutorExit::Syscall);
        }
        self.route_outcome(engine, control, frame, outcome)
    }

    fn poll_with_engine_typed(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let _current_mm = carrick_thread::fork_quiesce::bind_current_mm_quiesce(
            self.kernel.pt_quiesce(),
            self.kernel.fork_quiesce(),
        );
        let result = self.poll_with_engine(engine, control);
        self.route_poll_result(result)
    }

    pub(super) fn route_poll_result(
        &mut self,
        result: Result<executor::ExecutorExit, ProductionHvpatchPollError>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        match result {
            Err(ProductionHvpatchPollError::Runtime(RuntimeError::Dispatch(
                carrick_kernel::dispatch::DispatchError::HostWaitRetired,
            ))) if !self.phase.is_terminal_transition() => {
                // A peer already removed this exact thread. Do not publish a
                // syscall return, touch guest registers, or claim process exit.
                self.state.capture_child_tid_clear()?;
                self.state.handoff_child_tid_clear();
                Ok(self.finish(Ok(VcpuLoopOutcome::ThreadDone)))
            }
            Err(ProductionHvpatchPollError::Runtime(error)) => {
                match self.take_pending_exec_terminal() {
                    Some(pending) => Err(ProductionHvpatchPollError::Exec(Box::new(
                        PendingExecTerminalError { error, pending },
                    ))),
                    None if matches!(
                        &self.phase,
                        HvpatchProductionPhase::TerminalProcessDrain { .. }
                            | HvpatchProductionPhase::TerminalRetireRetry { .. }
                    ) || matches!(&self.phase,
                    HvpatchProductionPhase::RetainedMemoryRetry { action }
                    | HvpatchProductionPhase::ResumeRetainedOwner { action }
                    | HvpatchProductionPhase::EnrollRetainedMemory { action, .. }
                    | HvpatchProductionPhase::ResumeRetainedPhysical { action, .. }
                    if matches!(
                        action.as_ref(),
                        RetainedMemoryAction::ProcessFinish { .. }
                            | RetainedMemoryAction::CoreCapture { .. }
                    )) =>
                    {
                        Err(ProductionHvpatchPollError::TerminalOwner(error))
                    }
                    None => Err(ProductionHvpatchPollError::Runtime(error)),
                }
            }
            result => result,
        }
    }

    /// Extract a suspended exec's exact context and terminal authority without
    /// reopening clone admission. This is the sole error-boundary extraction
    /// for failures before the main phase dispatch (control lookup,
    /// exact-context recovery, or vCPU/MM re-admission).
    fn take_pending_exec_terminal(&mut self) -> Option<PendingExecTerminal> {
        let phase = std::mem::replace(&mut self.phase, HvpatchProductionPhase::Resident);
        match phase {
            HvpatchProductionPhase::ExecSiblingDrain { context, owner } => {
                let (terminal_context, handoff) = (*owner).into_terminal_authority();
                drop(context);
                Some(PendingExecTerminal {
                    context: terminal_context,
                    handoff,
                })
            }
            HvpatchProductionPhase::RetainedMemoryRetry { action }
            | HvpatchProductionPhase::ResumeRetainedOwner { action }
            | HvpatchProductionPhase::ResumeRetainedPhysical { action, .. }
                if matches!(action.as_ref(), RetainedMemoryAction::ExecDrain { .. }) =>
            {
                let RetainedMemoryAction::ExecDrain { owner, .. } = *action else {
                    return None;
                };
                let (context, handoff) = (*owner).into_terminal_authority();
                Some(PendingExecTerminal { context, handoff })
            }
            other => {
                self.phase = other;
                None
            }
        }
    }
}

impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopPoll for ProductionHvpatchLoopJob<E>
where
    E::SiblingSpec: 'static,
{
    fn pt_quiesce(&self) -> Arc<crate::fork_quiesce::PtQuiesce> {
        self.kernel.pt_quiesce()
    }

    fn fork_quiesce(&self) -> Arc<crate::fork_quiesce::ForkQuiesce> {
        self.kernel.fork_quiesce()
    }

    fn poll(
        &mut self,
        engine: &mut dyn std::any::Any,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit {
        let Some(engine) = engine.downcast_mut::<E>() else {
            return executor::ExecutorExit::InvalidState;
        };
        let exit = match self.poll_with_engine_typed(engine, control) {
            Ok(exit) => exit,
            Err(ProductionHvpatchPollError::Exec(pending)) => {
                let PendingExecTerminalError { error, pending } = *pending;
                self.begin_persistent_process_terminal_from_exec(
                    engine,
                    PersistentTerminal::Error(error),
                    pending,
                )
            }
            Err(ProductionHvpatchPollError::TerminalOwner(error)) => {
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "terminal owner failed while retaining clear-child-tid custody: {error}"
                );
            }
            Err(ProductionHvpatchPollError::Runtime(error)) => {
                let context = self
                    .state
                    .service_kernel_context
                    .as_ref()
                    .unwrap_or_else(|| carrick_fatal!("vcpu_loop::service_context", "ThreadRuntimeState missing service_kernel_context on engine error terminal transition"))
                    .retain_exact();
                self.begin_persistent_process_terminal(
                    engine,
                    PersistentTerminal::Error(error),
                    context,
                )
            }
        };
        if self.phase.needs_terminal_cpu_save()
            && let Some(binding) = control.binding
        {
            binding.set_terminal_save();
        }
        exit
    }

    fn end_residency(&mut self) {
        if let Some(participation) = self.state.guest_execution.as_mut() {
            participation.vacate_slot();
        }
    }

    fn after_terminal_settlement(&mut self) {
        self.publish_terminal_result();
    }

    fn after_reaped_settlement(&mut self) {
        // Same publication the lost-process-exit-claim path makes, for the
        // same reason: this thread is terminated and carries no outcome of its
        // own, so the `ThreadDone` its owner's member drain would have
        // published is published from the settlement that owns it. Without
        // this the job's `HvpatchLoopResult` was never filled and its
        // container process job waited on it forever (`go_types`).
        if let Err(error) = self.publish_lost_claim_terminal_result() {
            self.terminal_result = Some(Err(error));
            self.publish_terminal_result();
        }
    }

    fn after_executor_failure_settlement(
        &mut self,
        detail: String,
    ) -> continuation::ExecutorFailureSettlement {
        // The failed executor will not run this task again: its vCPU must not
        // stay occupied by it.
        self.end_residency();
        if self.terminal_settlement.is_published() {
            return continuation::ExecutorFailureSettlement::AlreadyPublished;
        }
        if self.terminal_result.is_some() {
            self.publish_terminal_result();
            return continuation::ExecutorFailureSettlement::PublishCurrent;
        }

        let receipt = match self.take_pending_exec_terminal() {
            Some(PendingExecTerminal { context, handoff }) => {
                let receipt = handoff.claim_process_exit().unwrap_or_else(|failure| {
                    tracing::error!(%failure, "claim unexpected executor-failure exec handoff");
                    carrick_fatal!(
                        "hvpatch::exec_terminal",
                        "claim unexpected executor-failure exec handoff failed: {failure}"
                    );
                });
                self.state.service_kernel_context = Some(context.retain_exact());
                self.state.kernel_thread = Some(Arc::clone(context.thread()));
                if receipt.claim == ProcessExitClaim::Owner {
                    self.kernel.begin_process_exit();
                }
                receipt
            }
            None => self
                .kernel
                .try_claim_persistent_process_exit(self.state.this_tid)
                .unwrap_or_else(|failure| {
                    tracing::error!(%failure, "claim unexpected executor-failure process exit");
                    carrick_fatal!(
                        "kernel::terminal_settlement",
                        "claim unexpected executor-failure process exit failed: {failure}"
                    );
                }),
        };
        match receipt.claim {
            ProcessExitClaim::LostToExec | ProcessExitClaim::AlreadyOwned => {
                // Losing the claim used to defer publication to the process
                // terminal owner. That owner only ever publishes the members
                // its drain snapshot holds, and an `execve` survivor is removed
                // from the member list by `finish_persistent_process_handles`
                // and never re-enrolled -- so a lost-claim survivor's result was
                // published by nobody. Its container process job then waited on
                // an `HvpatchLoopResult` forever, with every Kernel task retired
                // and every executor idle (the `go build` / `go_types` exit
                // wedge). The outcome is not in doubt here: another thread owns
                // the process exit, so Linux has terminated this one, which is
                // exactly the `ThreadDone` the owner's member drain would have
                // published. Publish it from the settlement that owns it.
                self.after_reaped_settlement();
                return continuation::ExecutorFailureSettlement::PublishCurrent;
            }
            ProcessExitClaim::Owner | ProcessExitClaim::Pending => {}
        }

        if receipt.claim == ProcessExitClaim::Pending {
            // The failed worker cannot block on a clone permit held by another
            // executor. Arm the fail-closed root wait first, stop every known
            // sibling, then let a failure-only coordinator publish the exact
            // member snapshot after clone admission reaches zero.
            self.kernel.begin_process_exit();
        }
        let sibling_stop = self
            .state
            .persistent_sibling_stop_authority()
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "retain unexpected executor-failure sibling stop");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "retain unexpected executor-failure sibling stop failed: {failure}"
                );
            });
        sibling_stop
            .publish(&self.kernel)
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "stop siblings after unexpected executor failure");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "stop siblings after unexpected executor failure failed: {failure}"
                );
            });

        if receipt.claim == ProcessExitClaim::Owner {
            publish_unexpected_executor_failure_retirement(
                &self.kernel,
                &self.state.threads,
                &self.completion,
                detail,
            )
            .unwrap_or_else(|failure| {
                tracing::error!(%failure, "publish unexpected executor-failure retirement");
                carrick_fatal!(
                    "kernel::terminal_settlement",
                    "publish unexpected executor-failure retirement failed: {failure}"
                );
            });
        } else {
            let kernel = Arc::clone(&self.kernel);
            let threads = self.state.threads.clone();
            let current = self.completion.clone();
            let owner = self.state.this_tid;
            if let Err(failure) = std::thread::Builder::new()
                .name("carrick-exit-failure-drain".to_owned())
                .spawn(move || {
                    if let Err(failure) = kernel
                        .clone_admission
                        .wait_for_claimed_process_exit_clone_drain(
                            owner,
                            PHYSICAL_JOB_RETIREMENT_TIMEOUT,
                        )
                        .and_then(|()| sibling_stop.publish(&kernel))
                        .and_then(|()| {
                            publish_unexpected_executor_failure_retirement(
                                &kernel, &threads, &current, detail,
                            )
                        })
                    {
                        // `begin_process_exit` already armed the root's bounded
                        // publication wait. Leaving the receipt absent is the
                        // fail-closed outcome; never synthesize an incomplete
                        // member list after a clone-drain failure.
                        tracing::error!(%failure, "unexpected executor-failure retirement coordinator failed");
                    }
                })
            {
                tracing::error!(%failure, "spawn unexpected executor-failure retirement coordinator");
            }
        }

        self.publish_terminal_result();
        continuation::ExecutorFailureSettlement::PublishCurrent
    }

    fn take_address_space_retirement(
        &mut self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        self.pending_terminal_retirement.take()
    }

    fn apply_detached_address_space_retirement(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError> {
        let tid = self.state.this_tid.raw();
        let pid = self
            .kernel
            .hvpatch_process
            .as_ref()
            .map(|process| process.pid())
            .unwrap_or(tid);
        let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
            carrick_observability::probes::HvpatchTopologyOperation::ProcessRetire,
            pid,
            tid,
        );
        let (kernel, mm) = self.take_terminal_inventory_authority()?;
        let result = kernel
            .frame_inventory()
            .apply(mm, commit)
            .map(|_| ())
            .map_err(|error| {
                TrapError::Hypervisor(format!(
                    "publish detached terminal inventory retirement: {error}"
                ))
            });
        drop(registry);
        result
    }

    /// The same publication, but returning the authenticated receipt a published
    /// `HvpatchTaskMmAuthority` needs to leave its `Active` phase.
    fn apply_detached_address_space_retirement_with_receipt(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError> {
        let tid = self.state.this_tid.raw();
        let pid = self
            .kernel
            .hvpatch_process
            .as_ref()
            .map(|process| process.pid())
            .unwrap_or(tid);
        let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
            carrick_observability::probes::HvpatchTopologyOperation::ProcessRetire,
            pid,
            tid,
        );
        let (kernel, mm) = self.take_terminal_inventory_authority()?;
        let result = kernel
            .frame_inventory()
            .apply_retirement_with_receipt(mm, commit)
            .map(|(_, receipt)| receipt)
            .map_err(|error| {
                TrapError::Hypervisor(format!(
                    "publish detached terminal inventory retirement receipt: {error}"
                ))
            });
        drop(registry);
        result
    }
}

/// Engine-free logical state for the HVPatch vCPU loop.  The backend engine is
/// lent to `poll_quantum_with_engine` by its persistent owner pthread and is
/// never stored here.  Production logical/runtime fields are moved into this
/// object as the seven async suspension arms are lowered to the typed states
/// above.
pub(crate) struct HvpatchLoopJob<E> {
    suspended: Option<HvpatchLoopSuspension>,
    injected_lease: Option<Arc<InjectedExecutionLeaseSlot>>,
    production: Option<Box<dyn ProductionHvpatchLoopPoll>>,
    poller: fn(
        &mut HvpatchLoopJob<E>,
        &mut E,
        &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit,
    #[cfg(test)]
    scripted: std::collections::VecDeque<HvpatchLoopSuspension>,
    #[cfg(test)]
    resumed: Vec<HvpatchLoopSuspension>,
    _marker: std::marker::PhantomData<fn(&mut E)>,
}

#[cfg(test)]
pub(crate) trait ScriptedHvpatchLoopEngine {
    fn record_injected_resume(&mut self, resumed: &[HvpatchLoopSuspension]);
}

#[cfg(test)]
impl<E: ScriptedHvpatchLoopEngine> HvpatchLoopJob<E> {
    pub(super) fn scripted_for_test(
        boundaries: impl IntoIterator<Item = HvpatchLoopSuspension>,
    ) -> Self {
        Self {
            suspended: None,
            injected_lease: None,
            production: None,
            poller: Self::poll_scripted_for_test,
            scripted: boundaries.into_iter().collect(),
            resumed: Vec::new(),
            _marker: std::marker::PhantomData,
        }
    }

    fn poll_scripted_for_test(
        job: &mut Self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit {
        let need_resched = control.need_resched();
        match job.poll_quantum_with_engine(engine, need_resched) {
            HvpatchLoopPoll::Suspended(HvpatchLoopSuspension::BlockedContinuation) => {
                executor::ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                )
            }
            HvpatchLoopPoll::Suspended(HvpatchLoopSuspension::SchedulerYield) => {
                executor::ExecutorExit::Yielded
            }
            HvpatchLoopPoll::Suspended(HvpatchLoopSuspension::Preemption) => {
                executor::ExecutorExit::Preempted
            }
            HvpatchLoopPoll::Suspended(
                HvpatchLoopSuspension::ExecSiblingDrain
                | HvpatchLoopSuspension::VforkParent
                | HvpatchLoopSuspension::TerminalSiblingDrain,
            ) => executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState,
            ),
            HvpatchLoopPoll::Suspended(HvpatchLoopSuspension::InitialAdmission) => {
                executor::ExecutorExit::Quiesced
            }
            HvpatchLoopPoll::Exited => executor::ExecutorExit::Exited,
        }
    }

    pub(super) fn poll_quantum_with_engine(
        &mut self,
        engine: &mut E,
        _need_resched: bool,
    ) -> HvpatchLoopPoll {
        let Some(boundary) = self.scripted.pop_front() else {
            self.suspended = None;
            engine.record_injected_resume(&self.resumed);
            return HvpatchLoopPoll::Exited;
        };
        self.resumed.push(boundary);
        engine.record_injected_resume(&self.resumed);
        self.suspended = Some(boundary);
        HvpatchLoopPoll::Suspended(boundary)
    }

    pub(super) const fn suspended_at(&self) -> Option<HvpatchLoopSuspension> {
        self.suspended
    }
}

impl<E: 'static> HvpatchLoopJob<E> {
    pub(crate) fn production(
        job: ProductionHvpatchLoopJob<E>,
        injected_lease: Arc<InjectedExecutionLeaseSlot>,
    ) -> Self
    where
        E: ThreadedEngine,
        E::SiblingSpec: 'static,
    {
        Self {
            suspended: Some(HvpatchLoopSuspension::InitialAdmission),
            injected_lease: Some(injected_lease),
            production: Some(Box::new(job)),
            poller: Self::poll_production,
            #[cfg(test)]
            scripted: std::collections::VecDeque::new(),
            #[cfg(test)]
            resumed: Vec::new(),
            _marker: std::marker::PhantomData,
        }
    }

    fn poll_production(
        job: &mut Self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit {
        let Some(production) = job.production.as_mut() else {
            return executor::ExecutorExit::InvalidState;
        };
        let _current_mm = carrick_thread::fork_quiesce::bind_current_mm_quiesce(
            production.pt_quiesce(),
            production.fork_quiesce(),
        );
        let exit = production.poll(engine, control);
        job.suspended = match exit {
            executor::ExecutorExit::BlockedContinuation { .. }
            | executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            ) => Some(HvpatchLoopSuspension::BlockedContinuation),
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState,
            ) => match job.suspended {
                Some(HvpatchLoopSuspension::ExecSiblingDrain) => {
                    Some(HvpatchLoopSuspension::ExecSiblingDrain)
                }
                Some(HvpatchLoopSuspension::VforkParent) => {
                    Some(HvpatchLoopSuspension::VforkParent)
                }
                _ => Some(HvpatchLoopSuspension::TerminalSiblingDrain),
            },
            executor::ExecutorExit::Yielded => Some(HvpatchLoopSuspension::SchedulerYield),
            executor::ExecutorExit::Preempted => Some(HvpatchLoopSuspension::Preemption),
            executor::ExecutorExit::Exited | executor::ExecutorExit::InvalidState => None,
            _ => None,
        };
        exit
    }
}

impl<E: 'static> continuation::PersistentQuantumJob for HvpatchLoopJob<E> {
    fn poll_quantum_with_engine(
        &mut self,
        engine: &mut dyn std::any::Any,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> executor::ExecutorExit {
        let Some(engine) = engine.downcast_mut::<E>() else {
            return executor::ExecutorExit::InvalidState;
        };
        let lease_slot = control.authority_slot_mut() as *mut _;
        let injected_lease = self.injected_lease.clone();
        let _lease_publication = injected_lease.as_ref().map(|slot| slot.install(lease_slot));
        (self.poller)(self, engine, control)
    }

    fn after_terminal_settlement(&mut self) {
        if let Some(production) = self.production.as_mut() {
            production.after_terminal_settlement();
        }
    }

    fn end_residency(&mut self) {
        if let Some(production) = self.production.as_mut() {
            production.end_residency();
        }
    }

    fn after_reaped_settlement(&mut self) {
        if let Some(production) = self.production.as_mut() {
            production.after_reaped_settlement();
        }
    }

    fn after_executor_failure_settlement(
        &mut self,
        detail: String,
    ) -> continuation::ExecutorFailureSettlement {
        match self.production.as_mut() {
            Some(production) => production.after_executor_failure_settlement(detail),
            None => continuation::ExecutorFailureSettlement::PublishCurrent,
        }
    }

    fn take_address_space_retirement(
        &mut self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        self.production
            .as_mut()
            .and_then(|production| production.take_address_space_retirement())
    }

    fn apply_detached_address_space_retirement(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError> {
        self.production
            .as_mut()
            .ok_or_else(|| {
                TrapError::Hypervisor(
                    "scripted HVPatch job has no detached address-space authority".to_owned(),
                )
            })?
            .apply_detached_address_space_retirement(commit)
    }

    fn apply_detached_address_space_retirement_with_receipt(
        &mut self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError> {
        self.production
            .as_mut()
            .ok_or_else(|| {
                TrapError::Hypervisor(
                    "scripted HVPatch job has no detached address-space authority".to_owned(),
                )
            })?
            .apply_detached_address_space_retirement_with_receipt(commit)
    }
}

/// RAII-timed completion record for Linux syscalls multiplexed inside the
/// one-VM hvpatch host process. Keeping publication in `Drop` covers every
/// returned, blocking, fork/exec, exit, and error path that unwinds normally,
/// without changing control flow. A terminal `_exit` cannot run destructors and
/// is intentionally absent from the completed population.
pub(crate) struct HvpatchSyscallServiceGuard {
    pid: i32,
    tid: i32,
    asid: u32,
    number: u64,
    started: std::time::Instant,
}

impl HvpatchSyscallServiceGuard {
    pub(crate) fn begin(
        identity: impl FnOnce() -> Option<(i32, u32)>,
        tid: i32,
        number: u64,
        args: [u64; 6],
    ) -> Option<Self> {
        // Neither task/MM identity resolution nor the clock is paid for
        // without a consumer of the begin probe.
        let (event, started) = crate::probes::hvpatch_syscall_service_begin_with(
            || {
                let (pid, asid) = identity()?;
                carrick_observability::probes::HvpatchSyscallService::new(pid, tid, asid, number, 0)
                    .ok()
            },
            args,
        )?;
        let pid = event.pid();
        let asid = event.asid();
        Some(Self {
            pid,
            tid,
            asid,
            number,
            started,
        })
    }
}

impl Drop for HvpatchSyscallServiceGuard {
    fn drop(&mut self) {
        use carrick_observability::probes::HvpatchSyscallService;

        let duration_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if let Ok(event) =
            HvpatchSyscallService::new(self.pid, self.tid, self.asid, self.number, duration_ns)
        {
            crate::probes::hvpatch_syscall_service(event);
            crate::probes::hvpatch_syscall_service_clear(event);
        }
    }
}

/// Wall-clock budget for the trap watchdog: a guest that keeps trapping but makes
/// NO signal-handler progress for this long is treated as genuinely wedged. The
/// default (30s) is comfortably above any legitimate syscall-bound burst (e.g. a
/// 10s SIGALRM-bounded `gettimeofday` loop) yet below the conformance harness's
/// outer per-run timeout (~40s), so a real wedge aborts cleanly here rather than
/// via the harness SIGKILL. Override with `CARRICK_MAX_WALL_MS`.
pub(crate) fn trap_watchdog_wall_window() -> std::time::Duration {
    // Read once: this sits on the watchdog checkpoint that every trap
    // quantum passes through, and a `getenv` per checkpoint was measurable
    // (0.6% of the arena-churn profile) for a value that never changes.
    static WINDOW: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *WINDOW.get_or_init(|| {
        let ms = ::std::env::var("CARRICK_MAX_WALL_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(30_000);
        std::time::Duration::from_millis(ms)
    })
}

/// One progress-aware trap-watchdog checkpoint decision.
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub(crate) enum TrapWatchdog {
    /// Under the count pre-filter — keep running (the cheap hot-path case).
    KeepRunning,
    /// Over the count pre-filter, but the guest made wall-clock progress within
    /// `max_wall` (a syscall-bound-but-progressing loop) — reset the count budget
    /// and keep running, do NOT abort.
    ResetBudget,
    /// Over the count pre-filter AND no signal-handler progress for `max_wall`
    /// (a genuine wedge) — abort the vCPU loop.
    Trip,
}

pub(crate) enum VcpuLoopLaunch {
    Direct(Result<VcpuLoopOutcome, RuntimeError>),
    Persistent {
        result: HvpatchLoopResult,
        completion: continuation::LogicalJobCompletion,
        process_retirement: ProcessPhysicalRetirement,
        /// The always-on runner invariant, carried so the CONTAINER ROOT's own
        /// wait is supervised too. The exit wedge parked here as readily as in
        /// `ContainerJobGroup::join`: this is the main thread's wait for the
        /// root process job, and an unsupervised wait here would leave the
        /// wedge in place for exactly the run every other lane goes through.
        liveness: ProcessGraphLiveness,
    },
}

impl VcpuLoopLaunch {
    pub(crate) fn is_persistent(&self) -> bool {
        matches!(self, Self::Persistent { .. })
    }

    /// Wait for this container root's main-thread job. Carrier-global pool
    /// shutdown belongs exclusively to the carrier terminal finalizer.
    pub(crate) fn wait(self) -> Result<VcpuLoopOutcome, RuntimeError> {
        match self {
            Self::Direct(result) => result,
            Self::Persistent {
                result,
                completion,
                process_retirement,
                liveness,
            } => {
                let outcome = result.wait_supervised(&liveness);
                // An aborted kernel's executor bindings are not going to
                // retire: the abort exists precisely because the graph will
                // not progress, and its guest threads are still loaded. Waiting
                // for retirement here reported "logical HVPatch job N published
                // before its executor binding retired" and MASKED the abort,
                // turning the one answer the caller needs into a generic
                // carrier failure.
                if matches!(outcome, Err(RuntimeError::KernelAborted { .. })) {
                    return outcome;
                }
                wait_for_physical_job_retirement(&completion)?;
                match &outcome {
                    Ok(_) => process_retirement.wait(&liveness)?,
                    Err(_) => process_retirement.wait_if_exit_started_or_published(&liveness)?,
                }
                tracing::info!(
                    outcome = match &outcome {
                        Ok(VcpuLoopOutcome::ProcessExit(_)) => "process-exit",
                        Ok(VcpuLoopOutcome::ThreadDone) => "thread-done",
                        Ok(_) => "other-ok",
                        Err(_) => "error",
                    },
                    "HVPatch root launch wait returned"
                );
                outcome
            }
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) struct PreparedHvpatchLogicalJob {
    pub(crate) binding: Arc<continuation::HvpatchTaskBinding>,
    pub(crate) result: HvpatchLoopResult,
    pub(crate) completion: continuation::LogicalJobCompletion,
    pub(crate) process_retirement: ProcessPhysicalRetirement,
    pub(crate) terminal_settlement: HvpatchExternalTerminalSettlement,
    pub(crate) context: carrick_kernel::kernel::KernelContext,
    pub(crate) cpu: carrick_kernel::kernel::objects::MigratableTaskState,
    pub(crate) generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    pub(crate) start_gate: Option<carrick_kernel::kernel::objects::OpenedStartGate>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl PreparedHvpatchLogicalJob {
    pub(crate) fn install_start_gate(
        &mut self,
        start_gate: carrick_kernel::kernel::objects::OpenedStartGate,
    ) -> Result<(), TrapError> {
        if self.start_gate.replace(start_gate).is_some() {
            return Err(TrapError::Hypervisor(
                "HVPatch logical job received duplicate start-gate proof".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) fn activation_proof(&mut self) -> Result<executor::TaskActivationProof, TrapError> {
        let start_gate = self.start_gate.take().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch start-gate proof was already consumed".to_owned())
        })?;
        executor::TaskActivationProof::validate(
            &self.context,
            &self.cpu,
            self.generation,
            self.binding.identity(),
            start_gate,
        )
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn rebind_hvf_thread_births(
    kernel: &Kernel,
    state: &ThreadRuntimeState<carrick_aarch64::Aarch64EngineCore<HvfPersistentCarrier>>,
    context: &carrick_kernel::kernel::KernelContext,
    engine: &carrick_aarch64::Aarch64EngineCore<HvfPersistentCarrier>,
    cpu: carrick_kernel::kernel::objects::MigratableTaskState,
) -> Result<(), TrapError> {
    let template =
        carrick_aarch64::task_only::loaded_engine_thread_birth_template(engine, &cpu.cpu)?;
    bind_hvf_thread_births(
        kernel,
        state,
        context,
        cpu,
        Some(super::thread_adoption::BackendBirthTemplate::Carrier(
            Box::new(template),
        )),
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn bind_hvf_thread_births<E: ThreadedEngine + 'static>(
    kernel: &Kernel,
    state: &ThreadRuntimeState<E>,
    context: &carrick_kernel::kernel::KernelContext,
    cpu: carrick_kernel::kernel::objects::MigratableTaskState,
    template: Option<super::thread_adoption::BackendBirthTemplate<HvfPersistentCarrier>>,
) -> Result<(), TrapError>
where
    E::SiblingSpec: 'static,
{
    super::thread_adoption::bind_executable_thread_births(
        kernel,
        state,
        context,
        cpu,
        template,
        HvpatchRuntimeDirectory::carrier_tasks,
        activate_hvf_born_thread::<E>,
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn activate_hvf_born_thread<E: ThreadedEngine + 'static>(
    context: &carrick_kernel::kernel::KernelContext,
    reservation: carrick_kernel::kernel::thread_adoption::ThreadBirthAdoptionReservation,
    frame: &carrick_el1_abi::ThreadCtx,
    before_publish: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(), TrapError>
where
    E::SiblingSpec: 'static,
{
    use super::thread_adoption::{
        BackendTaskOnlyState, ThreadRuntimeAdoptionError, adopt_thread_runtime_with_backend,
        publish_after_retirement,
    };
    let mut adopted = match adopt_thread_runtime_with_backend::<
        E,
        BackendTaskOnlyState<HvfPersistentCarrier>,
    >(reservation, context, Some(frame))
    {
        Ok(adopted) => adopted,
        // The caller frees this exact stopped zone record. The kernel's
        // terminal owner retires its row; no runtime registry/job may appear
        // after that owner's member census has closed.
        Err(ThreadRuntimeAdoptionError::TerminalOwner) => {
            return before_publish().map_err(TrapError::Hypervisor);
        }
        Err(ThreadRuntimeAdoptionError::Trap(error)) => return Err(error),
    };
    let birth_admission = adopted.birth_admission.take();
    let cpu = adopted
        .cpu
        .take()
        .ok_or_else(|| TrapError::Hypervisor("born adoption lost CPU custody".into()))?;
    let mut backend = adopted
        .backend
        .take()
        .ok_or_else(|| TrapError::Hypervisor("born adoption lost backend custody".into()))?;
    let (cow, authority_id) = adopted
        .cow
        .take()
        .ok_or_else(|| TrapError::Hypervisor("born adoption lost COW custody".into()))?;
    let runtime = adopted
        .kernel
        .hvpatch_runtime
        .as_ref()
        .ok_or_else(|| TrapError::Hypervisor("born adoption lost directory".into()))?
        .clone();
    let scheduler = runtime.continuation_services(context.kernel()).0;
    let generation = scheduler
        .publish_initial_task_state_gated(context.thread(), cpu.clone())
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    let token = cow
        .issue_reserved_hvpatch_child_token(context, authority_id)
        .map_err(TrapError::Hypervisor)?;
    lifecycle::bind_activate_child::<carrick_aarch64::Aarch64EngineCore<HvfPersistentCarrier>, _>(
        &mut lifecycle::ProductionHvpatchCloneBackendOps,
        &mut backend,
        token,
        || Ok(()),
    )
    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    let tid = ThreadId::from_kernel_thread_identity(context.thread().key().tid.raw());
    adopted
        .state
        .registry
        .register_child_with_tid(tid, context.thread().control_slot().clear_child_tid());
    let threads = adopted.state.threads.clone();
    let mut logical = prepare_hvpatch_logical_job(HvpatchLogicalJobInput {
        kernel: adopted.kernel,
        state: adopted.state,
        task_backend: executor::HvpatchTaskEngineBindingState::<HvfPersistentCarrier>::task_only(
            backend,
        ),
        context: context.retain_exact(),
        cpu,
        generation,
        injected_lease: adopted.injected_lease,
        bootstrap_process_child: None,
        bootstrap_thread_child: false,
    })?;
    let dormant = runtime.persistent_bindings().prepare_submission(
        &scheduler,
        executor::TaskSubmissionShape::ProcessBirth(adopted.submission),
        None,
        context.thread().clone(),
        generation,
        logical.binding.clone(),
    )?;
    threads::enroll_persistent_process_member(&threads, &logical.terminal_settlement);
    let gate = context
        .thread()
        .take_opened_start_gate(generation)
        .ok_or_else(|| TrapError::Hypervisor("born adoption lost start proof".into()))?;
    logical.install_start_gate(gate)?;
    let proof = logical.activation_proof()?;
    let result = publish_after_retirement(context.thread().key(), before_publish, || {
        dormant.activate(&scheduler, context.thread().clone(), proof)
    });
    // Registration, member enrollment and submission are all inside admission.
    drop(birth_admission);
    result
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) struct HvpatchLogicalJobInput<E: ThreadedEngine> {
    pub(crate) kernel: Kernel,
    pub(crate) state: ThreadRuntimeState<E>,
    pub(crate) task_backend: executor::HvpatchTaskEngineBindingState<HvfPersistentCarrier>,
    pub(crate) context: carrick_kernel::kernel::KernelContext,
    pub(crate) cpu: carrick_kernel::kernel::objects::MigratableTaskState,
    pub(crate) generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    pub(crate) injected_lease: Arc<InjectedExecutionLeaseSlot>,
    pub(crate) bootstrap_process_child: Option<ProcessChildBootstrap>,
    pub(crate) bootstrap_thread_child: bool,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn prepare_hvpatch_logical_job<E: ThreadedEngine + 'static>(
    input: HvpatchLogicalJobInput<E>,
) -> Result<PreparedHvpatchLogicalJob, TrapError>
where
    E::SiblingSpec: 'static,
{
    let HvpatchLogicalJobInput {
        kernel,
        state,
        mut task_backend,
        context,
        cpu,
        generation,
        injected_lease,
        bootstrap_process_child,
        bootstrap_thread_child,
    } = input;
    if context.thread().key()
        != state
            .kernel_thread
            .as_ref()
            .ok_or_else(|| {
                TrapError::Hypervisor("prepared HVPatch job has no exact Kernel thread".to_owned())
            })?
            .key()
        || context.shared().mm().id() != cpu.mm
    {
        return Err(TrapError::Hypervisor(
            "prepared HVPatch logical job rejected Kernel/CPU/MM identity".to_owned(),
        ));
    }
    bind_hvf_thread_births(
        &kernel,
        &state,
        &context,
        cpu.clone(),
        task_backend.thread_birth_template(&cpu.cpu)?,
    )?;
    let result = HvpatchLoopResult::pending();
    let completion = continuation::LogicalJobCompletion::pending();
    let terminal_settlement =
        HvpatchExternalTerminalSettlement::new(result.clone(), completion.clone());
    let process_retirement = kernel.process_physical_retirement.clone();
    let identity = executor::TaskLoadIdentity {
        abi: cpu.cpu.guest_abi(),
        version: cpu.cpu.version(),
        mm: cpu.mm,
        asid_generation: cpu.asid_generation,
    };
    let process = kernel
        .hvpatch_process
        .as_ref()
        .ok_or_else(|| TrapError::Hypervisor("HVPatch logical job has no process MM".to_owned()))?;
    let stage1_mm = process
        .stage1_mm_lease()
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    let production = ProductionHvpatchLoopJob {
        kernel,
        state,
        phase: if bootstrap_thread_child {
            HvpatchProductionPhase::BootstrapThreadChild
        } else {
            bootstrap_process_child.map_or(
                HvpatchProductionPhase::Resident,
                HvpatchProductionPhase::BootstrapProcessChild,
            )
        },
        registration_wait: None,
        slot_wait: None,
        terminal_settlement: terminal_settlement.clone(),
        terminal_result: None,
        completion: completion.clone(),
        traps: 0,
        budget_floor: 0,
        seen_signal_progress: signal_progress_count(),
        last_signal_progress: Instant::now(),
        terminal_runtime: PersistentTerminalRuntimeState::Resident,
        pending_terminal_retirement: None,
        pending_terminal_inventory: None,
        external_exec: None,
    };
    let job = HvpatchLoopJob::production(production, injected_lease);
    let quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
        Box::new(job),
        completion.clone(),
    ));
    let binding = Arc::new(continuation::HvpatchTaskBinding::new_with_aarch64_backend(
        identity,
        quantum,
        task_backend,
        stage1_mm,
    )?);
    Ok(PreparedHvpatchLogicalJob {
        binding,
        result,
        completion,
        process_retirement,
        terminal_settlement,
        context: context.retain_exact(),
        cpu,
        generation,
        start_gate: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn launch_persistent_hvpatch_job<E: ThreadedEngine + 'static>(
    kernel: Kernel,
    engine: E,
    registry: Arc<ThreadRegistry>,
    futex: Arc<FutexTable>,
    platform_futex: Arc<dyn PlatformFutex>,
    platform_futex_factory: PlatformFutexFactory,
    linux_tid: carrick_kernel::kernel::LinuxTid,
    this_tid: ThreadId,
    threads: impl Into<VcpuThreadRegistry>,
    kicker: Arc<dyn VcpuRegistry>,
    in_guest: carrick_hal::InGuestFlag,
    max_traps: usize,
) -> VcpuLoopLaunch
where
    E::SiblingSpec: 'static,
{
    let threads = threads.into();
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = (
            kernel,
            engine,
            registry,
            futex,
            platform_futex,
            platform_futex_factory,
            linux_tid,
            this_tid,
            threads,
            kicker,
            in_guest,
            max_traps,
        );
        VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(
            "HVPatch persistent executors require macOS/aarch64 HVF".to_owned(),
        )))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let mut engine = engine;
        type HvfEngine = carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Engine;

        let mut prepared = match prepare_initial_runner_handoff(
            &kernel,
            &mut engine,
            &kicker,
            linux_tid,
            this_tid,
        ) {
            Ok(prepared) => prepared,
            Err(error) => return VcpuLoopLaunch::Direct(Err(error)),
        };
        let prepared_task = prepared.task.take().unwrap_or_else(|| {
            carrick_fatal!(
                "vcpu_loop::job_launch",
                "Prepared persistent job missing task context during job launch"
            )
        });
        let context = prepared_task.context;
        let exact_cpu = prepared_task.cpu;
        let start_gate = prepared_task.start_gate;
        let thread = Arc::clone(context.thread());

        // The root's CPU state is staged data and it owns no vCPU (every vCPU
        // lives for the VM's life, EL1 plan 1a D2), so the factory may take
        // the owning carrier mappings: every failure below can drop them.
        let authority = match (&mut engine as &mut dyn std::any::Any).downcast_mut::<HvfEngine>() {
            Some(engine) => {
                // Root preparation has rebound the dispatcher to the carrier's
                // authoritative Kernel. The earlier image-loader dispatcher
                // owns only a temporary bootstrap graph and must not supply
                // the window mapped for these tasks.
                if let Some(backing) =
                    carrick_kernel::kernel::continuation::ipc::host_window_backing(
                        &kernel.dispatcher,
                    )
                    && let Err(error) = carrick_vmm_hvf::register_ipc_window_backing(backing)
                {
                    prepared.fail_exact();
                    return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
                }
                match <carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Vmm as carrick_aarch64::persistent::Aarch64PersistentCarrier>::persistent_executor_factory_authority(
                    engine,
                ) {
                    Ok(authority) => authority,
                    Err(error) => {
                        prepared.fail_exact();
                        return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
                    }
                }
            }
            None => {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(
                    "HVPatch launch rejected a non-HVF engine".to_owned(),
                )));
            }
        };

        let native_exec_admission = match kernel.begin_native_exec_service_admission() {
            Ok(admission) => admission,
            Err(error) => {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(format!(
                    "capture native exec capability: {error:?}"
                ))));
            }
        };
        if let super::NativeExecServiceAdmission::Install(native_exec_installer) =
            native_exec_admission
        {
            let native_exec_capability = native_exec_installer.capability();
            native_exec_capability.bind_run(Arc::downgrade(&kernel));
            let native_exec_registration = match authority.install_native_exec_service(
                native_exec_capability.id(),
                native_exec_capability
                    as Arc<
                        dyn carrick_hal::native_exec::NativeExecHostService<
                                carrick_vmm_hvf::trap::GuestMappingPlan,
                            >,
                    >,
            ) {
                Ok(registration) => registration,
                Err(error) => {
                    prepared.fail_exact();
                    return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
                }
            };
            if let Err(error) = native_exec_installer.complete(native_exec_registration) {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(error));
            }
        }

        // No guest has entered: its start gate remains held. The extracted
        // factory now owns the shared control backing, so register existing
        // file slots and restrictive policy before workers can run this root.
        if let Some(access) = authority.reservation_metadata_access() {
            if let Err(error) = access
                .install_completion_wake(Arc::new(carrick_kernel::el1_zone::MetadataCompletionWake))
            {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(format!(
                    "metadata completion registration failed: {error:?}"
                ))));
            }
            if let Err(error) =
                access.install_native_wait_channel_wake(Arc::new(TerminalNativeWaitWake))
            {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(format!(
                    "native terminal wake registration failed: {error:?}"
                ))));
            }
            if context
                .kernel()
                .bind_zone_namespace(Arc::new(access.clone()))
                .is_err()
            {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(
                    "carrier zone namespace resolver already bound".to_owned(),
                )));
            }
            if let Err(error) = kernel.dispatcher.install_reservation_provider(Arc::new(
                super::thread_lifecycle::carrier_reservations(access),
            )) {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(format!(
                    "carrier reservation provider installation failed: {error:?}"
                ))));
            }
        }
        super::fd_ceiling::register(
            &kernel.dispatcher,
            &context,
            authority.fd_ceiling_publisher(),
        );
        carrick_kernel::kernel::continuation::ipc::publish_file_table(&context);

        let boxed: Box<dyn std::any::Any> = Box::new(engine);
        let hvf_engine = match boxed.downcast::<HvfEngine>() {
            Ok(engine) => *engine,
            Err(_) => {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(
                    "HVPatch engine changed type during persistent handoff".to_owned(),
                )));
            }
        };
        let (task_backend, staged_cpu) =
            <carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Vmm as carrick_aarch64::persistent::Aarch64PersistentCarrier>::split_initial_task_engine(hvf_engine);
        // The staged registers already travel in `exact_cpu`; the staged
        // stage-1 maintenance debt travels in `task_backend`.
        drop(staged_cpu);

        let (execution_lease, injected_lease) = ExecutionLeaseCell::injected();
        let process_members = threads.clone();
        let mut state = ThreadRuntimeState::<HvfEngine>::new(
            registry,
            futex,
            platform_futex,
            platform_futex_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(&thread)),
            kernel.hvpatch_process.as_ref().map(|process| process.pid()),
            linux_tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            threads,
            kicker,
            in_guest,
            max_traps,
        );
        state.execution_lease = execution_lease;
        state.rebind_thread_births = Some(rebind_hvf_thread_births);
        state.service_kernel_context = Some(context.retain_exact());

        let mut logical = match prepare_hvpatch_logical_job(HvpatchLogicalJobInput {
            kernel: Arc::clone(&kernel),
            state,
            task_backend: executor::HvpatchTaskEngineBindingState::<HvfPersistentCarrier>::initial(
                task_backend,
            ),
            context,
            cpu: exact_cpu,
            generation: prepared.generation,
            injected_lease,
            bootstrap_process_child: None,
            bootstrap_thread_child: false,
        }) {
            Ok(logical) => logical,
            Err(error) => {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
            }
        };
        if let Err(error) = logical.install_start_gate(start_gate) {
            prepared.fail_exact();
            return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
        }
        let directory = kernel.hvpatch_runtime.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runtime_binding",
                "KernelState missing HVPatch runtime reference during persistent job launch"
            )
        });
        let dormant = match directory.persistent_bindings().prepare_submission(
            &prepared.scheduler,
            executor::TaskSubmissionShape::Root,
            None,
            Arc::clone(&thread),
            prepared.generation,
            Arc::clone(&logical.binding),
        ) {
            Ok(dormant) => dormant,
            Err(error) => {
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
            }
        };
        let proof = match logical.activation_proof() {
            Ok(proof) => proof,
            Err(error) => {
                drop(dormant);
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
            }
        };
        let member_publication =
            PersistentProcessMemberPublication::new(process_members, &logical.terminal_settlement);
        let started_pool = match directory.start_persistent_pool(
            authority,
            &PreparedPersistentServices {
                scheduler: Arc::clone(&prepared.scheduler),
                wait_service: Arc::clone(&prepared.wait_service),
            },
        ) {
            Ok(started) => started,
            Err(error) => {
                drop(dormant);
                prepared.fail_exact();
                return VcpuLoopLaunch::Direct(Err(error));
            }
        };
        logical
            .context
            .kernel()
            .prepare_executable_thread_births(&logical.context);
        if let Err(error) = dormant.activate(&prepared.scheduler, Arc::clone(&thread), proof) {
            // The job was never exposed. Remove its process-local drain handle
            // before closing a newly-created pool, or shutdown would wait on a
            // completion no scheduler row can ever publish.
            drop(member_publication);
            prepared.fail_exact();
            if started_pool && let Err(shutdown) = directory.shutdown_persistent_pool() {
                return VcpuLoopLaunch::Direct(Err(RuntimeError::Configuration(format!(
                    "HVPatch root activation failed: {error}; newly started pool rollback failed: {shutdown}"
                ))));
            }
            return VcpuLoopLaunch::Direct(Err(RuntimeError::Trap(error)));
        }
        member_publication.commit();
        prepared.disarm();
        VcpuLoopLaunch::Persistent {
            result: logical.result,
            completion: logical.completion,
            process_retirement: logical.process_retirement,
            liveness: directory.process_graph_liveness(),
        }
    }
}

pub(crate) struct PreparedInitialRunnerTask {
    context: carrick_kernel::kernel::KernelContext,
    cpu: carrick_kernel::kernel::objects::MigratableTaskState,
    start_gate: carrick_kernel::kernel::objects::OpenedStartGate,
}

pub(crate) struct PreparedInitialHandoff {
    task: Option<PreparedInitialRunnerTask>,
    scheduler: Arc<carrick_kernel::kernel::Scheduler>,
    wait_service: Arc<carrick_kernel::kernel::continuation::CarrierWaitService>,
    thread: carrick_kernel::kernel::ThreadRef,
    generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    armed: bool,
}

impl PreparedInitialHandoff {
    fn fail_exact(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self.scheduler.fail_runnable_exact(
            self.thread.key(),
            self.generation,
            carrick_kernel::kernel::objects::ExecutionFailure::SnapshotSaveFailed,
        );
        self.armed = false;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreparedInitialHandoff {
    fn drop(&mut self) {
        self.fail_exact();
    }
}

pub(crate) fn prepare_initial_runner_handoff<E: ThreadedEngine + 'static>(
    kernel: &Kernel,
    engine: &mut E,
    kicker: &Arc<dyn VcpuRegistry>,
    linux_tid: carrick_kernel::kernel::LinuxTid,
    this_tid: ThreadId,
) -> Result<PreparedInitialHandoff, RuntimeError> {
    let context = kernel
        .dispatcher
        .capture_kernel_context(linux_tid)
        .map_err(|error| {
            RuntimeError::Configuration(format!("capture initial runner task authority: {error}"))
        })?;
    let owned_mm = context.shared().mm();
    let mm = owned_mm.id();
    let asid_generation = kernel
        .hvpatch_process
        .as_ref()
        .map_or(mm.raw(), crate::hvpatch::ProcessContext::asid_generation);
    super::signal::admit_bound_mm(
        engine,
        &super::signal::BoundMm {
            mm: owned_mm,
            asid_generation,
        },
    );
    if let Some(process) = kernel.hvpatch_process.as_ref() {
        let owner_inventory = engine.frame_cow_owner_inventory().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch initial runner has no carrier host-owner inventory".to_owned(),
            )
        })?;
        let binding = process.mm_binding().ok_or_else(|| {
            RuntimeError::Configuration("HVPatch initial runner task has no ASID".to_owned())
        })?;
        engine.bind_frame_cow(
            Arc::new(KernelFrameCowAuthority {
                runtime: Arc::downgrade(kernel),
                deferred_anonymous: kernel.dispatcher.deferred_anonymous_state(mm),
                kernel: Arc::clone(context.kernel()),
                mm,
                owner_inventory,
                tid: this_tid,
                identity: carrick_hal::FrameCowIdentity {
                    linux_pid: process.pid(),
                    linux_tid: this_tid.raw(),
                    mm: mm.raw(),
                    asid: binding.asid.raw(),
                },
                pt_quiesce: kernel.dispatcher.pt_quiesce(),
            }),
            carrick_hal::FrameCowIdentity {
                linux_pid: process.pid(),
                linux_tid: this_tid.raw(),
                mm: mm.raw(),
                asid: binding.asid.raw(),
            },
        );
    }
    if !kernel.dispatcher.bind_deferred_anonymous_state(engine, mm) {
        return Err(RuntimeError::Configuration(
            "initial runner anonymous authority MM mismatch".to_owned(),
        ));
    }
    let directory = kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
        RuntimeError::Configuration("initial runner task has no runtime directory".to_owned())
    })?;
    let services = directory.prepare_persistent_services(context.kernel());
    let scheduler = Arc::clone(&services.scheduler);
    let cpu = engine
        .save_initial_runner_state()
        .map_err(RuntimeError::Trap)?;
    let state = carrick_kernel::kernel::objects::MigratableTaskState {
        cpu,
        mm,
        asid_generation,
    };
    let retained_cpu = state.clone();
    // Gated for the same reason the clone child is: the initial runner is
    // Kernel-runnable here, and its submission is admitted later.
    let generation = scheduler
        .publish_initial_task_state_gated(context.thread(), state)
        .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .ok_or_else(|| {
            RuntimeError::Configuration(
                "initial HVPatch runner has no exact opened Kernel start gate".to_owned(),
            )
        })?;
    let thread = Arc::clone(context.thread());
    let prepared = PreparedInitialHandoff {
        task: Some(PreparedInitialRunnerTask {
            context,
            cpu: retained_cpu,
            start_gate,
        }),
        scheduler,
        wait_service: services.wait_service,
        thread,
        generation,
        armed: true,
    };
    kicker.unregister(this_tid);
    if let Some(lease) = carrick_hal::vcpu_sched::take_current_lease() {
        carrick_hal::vcpu_sched::global().release(lease, carrick_hal::Yield::Blocked);
    }
    engine
        .audit_executor_boundary()
        .map_err(RuntimeError::Trap)?;
    Ok(prepared)
}

/// Decide what the progress-aware trap watchdog should do at one checkpoint.
///
/// The watchdog trips on a WALL-TIME stall, not on raw syscall count:
/// `traps_since_signal` exceeding `max_traps` is only a cheap pre-filter (it
/// gates the comparatively expensive wall-clock read at the call site). Once the
/// pre-filter fires, the guest is aborted only if there has ALSO been no
/// delivered-signal progress for `elapsed >= max_wall`; otherwise the count
/// budget is reset and the guest keeps running. Pure so the trip / no-trip
/// boundaries are unit-testable without a live vCPU.
fn trap_watchdog_decision<E, W>(
    traps_since_signal: usize,
    max_traps: usize,
    elapsed: E,
    max_wall: W,
) -> TrapWatchdog
where
    E: FnOnce() -> std::time::Duration,
    W: FnOnce() -> std::time::Duration,
{
    if traps_since_signal <= max_traps {
        TrapWatchdog::KeepRunning
    } else if elapsed() >= max_wall() {
        TrapWatchdog::Trip
    } else {
        TrapWatchdog::ResetBudget
    }
}

#[cfg(test)]
pub(crate) fn write_hvpatch_child_output(fd: i32, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "host output descriptor made no progress",
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::vcpu_loop::threads::{
        enroll_persistent_process_member, finish_persistent_process_handles,
    };
    use carrick_guest_mem::GuestMemory;
    use std::num::NonZeroU64;
    use std::time::{Duration, Instant};

    #[test]
    fn completed_wait_copyout_uses_the_existing_owner_resume_route() {
        use carrick_guest_mem::{
            CurrentMmMemory, GuestVa, MemoryError, MemoryPrepareError, UserMemoryVenue,
        };
        use carrick_kernel::kernel::continuation::{
            ContinuationCompletion, GuestOutputRange, OwnerWaitCancellation,
            fold_continuation_completion,
        };
        struct Refusing(carrick_el1_abi::PortalOwnerWait);
        impl GuestMemory for Refusing {
            fn user_memory_venue(&self) -> UserMemoryVenue {
                UserMemoryVenue::Owner
            }
            fn prepare_write(
                &mut self,
                _: &[carrick_guest_mem::GuestWriteRange],
            ) -> Result<Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>, MemoryPrepareError>
            {
                Err(MemoryPrepareError::OwnerWait(self.0))
            }
            fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
                unreachable!()
            }
            fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                panic!("must prepare output")
            }
        }
        impl CurrentMmMemory for Refusing {}
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let mm = context.shared().mm().id();
        let wait = unsafe {
            carrick_el1_abi::PortalOwnerWait::from_owner(
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    carrick_el1_abi::ReservationMm::new(mm.raw()).unwrap(),
                    NonZeroU64::new(1).unwrap(),
                ),
                carrick_el1_abi::PortalWaitCause::Editor,
                7,
            )
        };
        let completion = ContinuationCompletion::ReturnWithGuestWrites(
            0,
            vec![GuestOutputRange::new(GuestVa::new(0x7000), 16, mm, mm.raw()).unwrap()],
        );
        let outcome = fold_continuation_completion(
            completion,
            &dispatcher,
            &context,
            &mut Refusing(wait),
            (context.shared().mm().id(), context.shared().mm().id().raw()),
        )
        .unwrap()
        .unwrap();
        let (outcome, resume) = owner_copyin_route(outcome);
        assert_eq!(
            outcome,
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        let Some(OwnedSyscallResume::Output(pending)) = resume else {
            panic!("lost completed wait ownership")
        };
        assert!(pending.is_completed_wait());
        use carrick_el1_abi::Lifecycle;
        context
            .lifecycle_page()
            .process_exit_custody()
            .cancellation_authority()
            .publish(
                carrick_core::cancellation::ProcessCancellation::GroupExit,
                || panic!("no effects"),
            );
        assert!(matches!(
            super::super::owner_wait::OwnerWait::new((), OwnedSyscallResume::Output(pending))
                .settle(
                    || carrick_kernel::kernel::continuation::owner_wait_cancellation(&context),
                    |_| false
                ),
            super::super::owner_wait::Settlement::Cancelled(OwnerWaitCancellation::GroupExit)
        ));
    }

    #[test]
    fn owner_copyin_route_keeps_the_transfer_for_zone_resume() {
        use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
        use carrick_guest_mem::{
            CurrentMmMemory, MemoryError, MemoryReadSuspension, MemoryReadWait,
            OwnedReadContinuation,
        };

        struct Suspended(PortalOwnerWait);
        impl GuestMemory for Suspended {
            fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
                Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.0),
                    continuation: OwnedReadContinuation::new(b"copy".to_vec()),
                })))
            }
            fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                unreachable!()
            }
            fn resume_read(
                &self,
                continuation: OwnedReadContinuation,
            ) -> Result<Vec<u8>, MemoryError> {
                Ok(continuation.take::<Vec<u8>>().unwrap())
            }
        }
        impl CurrentMmMemory for Suspended {}

        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    ReservationMm::new(context.shared().mm().id().raw()).unwrap(),
                    NonZeroU64::new(3).unwrap(),
                ),
                PortalWaitCause::Reservations,
                7,
            )
        };
        let request = carrick_kernel::dispatch::SyscallRequest::new(
            carrick_abi::syscall::nr::WRITE.raw(),
            carrick_kernel::compat::SyscallArgs::from([1, 0x200120, 4, 0, 0, 0]),
        );
        let reporter = carrick_kernel::compat::CompatReporter::default();
        let mut memory = Suspended(wait);
        let first = dispatcher
            .dispatch(&context, request, &mut memory, &reporter)
            .unwrap();
        let (wait_outcome, resume) = super::owner_copyin_route(first);
        assert_eq!(
            wait_outcome,
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        let Some(OwnedSyscallResume::Io(OwnedIoResume::PreparedWrite(pending))) = resume else {
            panic!("owner route lost the exact transfer");
        };
        assert_eq!(pending.wait(), &MemoryReadWait::Owner(wait));

        let sleep = carrick_kernel::dispatch::SyscallRequest::new(
            carrick_abi::syscall::nr::NANOSLEEP.raw(),
            carrick_kernel::compat::SyscallArgs::from([0x200120, 0, 0, 0, 0, 0]),
        );
        let first = dispatcher
            .dispatch(&context, sleep, &mut memory, &reporter)
            .unwrap();
        let (wait_outcome, resume) = super::owner_copyin_route(first);
        assert_eq!(
            wait_outcome,
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        let Some(OwnedSyscallResume::Sleep(pending)) = resume else {
            panic!("sleep route lost the exact transfer");
        };
        assert_eq!(pending.wait(), &MemoryReadWait::Owner(wait));
        // The test backend supplies four bytes, not a complete timespec.
        // Only this completed malformed input may become EFAULT.
        assert_eq!(
            pending.resume(&memory),
            DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)
        );
    }

    #[test]
    fn serial_host_poll_boundary_delivers_owed_ipc_wake_before_forwarded_return() {
        use carrick_el1_abi::ipc::{EventMode, IpcBacking};
        use std::sync::atomic::{AtomicUsize, Ordering};

        const SLOT: usize = 3;
        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        let at = region.as_ptr() as usize
            + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + SLOT * core::mem::size_of::<carrick_el1_abi::CurrentTask>();
        // SAFETY: the aligned test region owns a complete zeroed CurrentTask.
        let task = unsafe { &*(at as *const carrick_el1_abi::CurrentTask) };
        let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let owner = context.kernel().ipc().unwrap();
        let object = owner.create_eventfd(0, EventMode::Counter).unwrap();
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        let queue = owner.test_wait_queue(object);
        let reader = queue.enroll_callback(move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let mut guard = owner
            .region()
            .lock(object, &carrick_kernel::el1_zone::HostLockWait)
            .unwrap();
        let step = guard.eventfd().unwrap().try_write(1);
        assert!(guard.publish(step.wake).host_owed);
        drop(guard);
        use carrick_el1_abi::Lifecycle;
        let _sibling = context
            .kernel()
            .reserve_thread_clone(
                &context,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(9_102))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        let page = context.thread().control_lease().lifecycle();
        let claim = page.claim_any().unwrap();
        let entry = claim.entry();
        let identity = page.identity(entry).unwrap();
        let born_tid =
            carrick_kernel::kernel::LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
        page.thread_born().unwrap();
        let caller = context.thread().key();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(caller.tid.raw()).raw(),
                caller_serial: caller.serial.raw(),
                clone_flags: (carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FS
                    | carrick_abi::LinuxCloneFlags::FILES)
                    .bits(),
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
        assert_eq!(
            page.state(entry.index()),
            Some((entry.generation(), carrick_el1_abi::EntryState::Born))
        );
        task.linux.mark_pending_host_work();
        task.linux.record_commit_owed(0xfeed);
        assert_eq!(wakes.load(Ordering::Relaxed), 0);

        // Poll has reached the host boundary for an ordinary forwarded call.
        // The thread ledger must settle before owed wakes are delivered.
        carrick_kernel::el1_delegation::settle_pending_host_work_for(SLOT, &dispatcher);
        assert!(!task.linux.has_pending_host_work());
        assert_eq!(
            page.state(entry.index()),
            Some((entry.generation(), carrick_el1_abi::EntryState::Published)),
            "poll host-work boundary must settle the thread ledger before wake delivery"
        );
        assert!(
            context
                .kernel()
                .context(context.task().key().id, born_tid)
                .is_ok(),
            "settled EL1 birth must be published in the kernel graph"
        );
        assert!(
            !owner.service_host_wake(object),
            "poll boundary left the eventfd wake owed"
        );
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(
            task.linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::ReplayOriginal { x0: 0xfeed })
        );
        assert_eq!(task.linux.take_served_boundary(), None);
        let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x10000, vec![0; 0x1000]);
        let outcome = dispatcher
            .dispatch(
                &context,
                carrick_kernel::dispatch::SyscallRequest::new(
                    178,
                    crate::compat::SyscallArgs::from([0; 6]),
                ),
                &mut memory,
                &crate::compat::CompatReporter::default(),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            carrick_kernel::dispatch::DispatchOutcome::Returned { value }
                if value == i64::from(context.thread().key().tid.raw())
        ));
        drop(reader);
        owner
            .release(IpcBacking::EventFd { object }.encode())
            .unwrap();
    }

    #[test]
    fn serial_host_terminal_wake_preserves_first_entry_activation_custody() {
        use carrick_el1_abi::Lifecycle;
        for already_host in [true, false] {
            use carrick_kernel::kernel::objects::ThreadExecutionState;
            let (_, scheduler, kernel, root, _, _) =
                test_carrier_graph_with_dispatcher!(72_433, SyscallDispatcher::new());
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            // A real host clone replenishes executable thread identities. Commit
            // a subsequent in-zone birth, then let the production ledger publish it.
            let _sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::FILES
                            | carrick_abi::LinuxCloneFlags::FS,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(72_434))
                .unwrap()
                .commit_for_el1()
                .unwrap()
                .start_thread()
                .unwrap()
                .into_context();
            let page = root.lifecycle_page();
            let claim = page.claim_any().unwrap();
            let entry = claim.entry();
            let identity = page.identity(entry).unwrap();
            let region = carrick_test_support::TestEl1Region::zeroed();
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().unwrap();
            let slot = carrick_el1_abi::SlotId::new(0);
            let mm = root.shared().mm().id().raw();
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, mm, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.enter_idle(slot, true, &carrick_sched_core::OwedPasses::new());
            let space = zone.spaces.publish_closed(mm, 0x10000, 0x10000).unwrap();
            zone.spaces.open(space);
            zone.install_space(slot, mm).unwrap();
            page.thread_born().unwrap();
            page.record_born(
                claim,
                carrick_el1_abi::BornRecord {
                    caller_task: root.thread().key().tid.raw() as u64,
                    caller_serial: root.thread().key().serial.raw(),
                    clone_flags: (carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM
                        | carrick_abi::LinuxCloneFlags::FILES
                        | carrick_abi::LinuxCloneFlags::FS)
                        .bits(),
                    clear_child_tid: 0,
                    blocked: carrick_el1_abi::BlockedMask(0),
                },
            )
            .unwrap();
            root.kernel().settle_thread_ledger();
            let born = root
                .kernel()
                .context(
                    root.task().key().id,
                    carrick_kernel::kernel::LinuxTid::from_abi_positive(identity.tid as i32)
                        .unwrap(),
                )
                .unwrap();
            let control = born.thread().control_slot();
            let address = control as *const _ as u64;
            let record = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: u64::from(identity.tid),
                    serial: identity.thread_serial,
                    mm,
                    file_table: root.resources().files().id().raw(),
                    generation: 0,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &*page as *const _ as u64,
                    control_slot: address,
                })
                .unwrap();
            let record = zone.record_ref(record);
            control.bind_zone_record(record);
            let wait_address = 0x8800;
            let guard = zone.short_lock(
                carrick_el1_abi::ZoneTables::bucket_of_with_context(mm, wait_address),
                &carrick_sched_core::ShortLockSpin,
            );
            let seq = zone.next_seq(record.id);
            zone.enqueue(&guard, record.id, seq, mm, wait_address, u32::MAX, 0)
                .unwrap();
            zone.publish_park(record.id, seq);
            drop(guard);
            assert_eq!(
                born.thread().execution_state(),
                ThreadExecutionState::Uninitialized
            );
            assert_eq!(
                page.state(entry.index()),
                Some((entry.generation(), carrick_el1_abi::EntryState::Published))
            );
            let mut activation_custody = None;
            if already_host {
                assert_eq!(
                    zone.claim_for_host(
                        record,
                        None,
                        carrick_el1_abi::Handback::Control,
                        &carrick_kernel::el1_zone::HostLockWait,
                        &|owned| carrick_sched_core::LockWait::complete_object_wake(
                            &carrick_kernel::el1_zone::HostLockWait,
                            owned.zone(),
                            owned
                        ),
                        &carrick_sched_core::OwedPasses::new()
                    ),
                    carrick_el1_abi::HostClaim::Claimed
                );
                crate::host_globals_tests::with_test_zone(zone, || {
                    carrick_kernel::el1_zone::hand_back(&[record]);
                });
                let carrick_el1_abi::Claim::Queued {
                    slot: activation_slot,
                    ..
                } = zone.record(record.id).claim()
                else {
                    panic!("first-entry handback was not queued");
                };
                let Some(carrick_el1_abi::ServiceHead::FirstEntry(custody)) = zone
                    .take_service_head_for_executor(
                        activation_slot,
                        &carrick_sched_core::OwedPasses::new(),
                    )
                else {
                    panic!("uninitialized service head did not yield activation custody");
                };
                assert_eq!(custody.record(), record);
                assert!(matches!(
                    zone.record(record.id).claim(),
                    carrick_el1_abi::Claim::Activating { .. }
                ));
                // Hold the token here: this is the deterministic executor pause
                // between queue removal and first-entry adoption.
                activation_custody = Some(custody);
            }
            control.request_host_exit();
            page.publish_exit_wait(carrick_core_abi::EntryMmKey::from_raw(mm), 0x9900);
            // This is the existing runtime batch, not a duplicate wake algorithm.
            assert_eq!(
                crate::host_globals_tests::with_test_zone(zone, || kernel
                    .wake_native_terminal_members(&root)
                    .unwrap()),
                1
            );
            assert_eq!(zone.record(record.id).entry_count(), 0);
            assert!(!zone.record(record.id).is_cancelled());
            if already_host {
                assert!(matches!(
                    zone.record(record.id).claim(),
                    carrick_el1_abi::Claim::Activating { .. }
                ));
                assert!(zone.free_first_entry_activation(activation_custody.take().unwrap()));
                assert!(zone.live(record).is_none());
                assert_eq!(zone.runnable_head(slot), None);
                assert_eq!(
                    zone.take_service_head(slot, &carrick_sched_core::OwedPasses::new()),
                    None
                );
            } else {
                let carrick_el1_abi::Claim::Queued {
                    slot: service_slot, ..
                } = zone.record(record.id).claim()
                else {
                    panic!("first-entry control handback was not queued");
                };
                assert_eq!(zone.runnable_head(service_slot), Some(record.id));
                assert_eq!(
                    zone.take_service_head(service_slot, &carrick_sched_core::OwedPasses::new()),
                    Some(record)
                );
            }
            assert_eq!(kernel.wake_native_terminal_members(&root).unwrap(), 0);
            scheduler.close();
        }
    }

    #[test]
    fn native_terminal_request_kicks_loaded_member_without_zone_record_once() {
        use carrick_kernel::kernel::{ExecutorBinding, ExecutorKick, ExecutorKickToken};
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug, Default)]
        struct Kick {
            exact: RuntimeTestExecutorKick,
            deliveries: AtomicUsize,
        }
        impl ExecutorKick for Kick {
            fn try_bind(&self, binding: ExecutorBinding) -> bool {
                self.exact.try_bind(binding)
            }
            fn unbind(&self, binding: ExecutorBinding) {
                self.exact.unbind(binding);
            }
            fn rebind_exact_with(
                &self,
                predecessor: ExecutorBinding,
                successor: ExecutorBinding,
                publish: &mut dyn FnMut() -> bool,
            ) -> bool {
                self.exact
                    .rebind_exact_with(predecessor, successor, publish)
            }
            fn deliver_exact(&self, token: ExecutorKickToken) -> bool {
                let delivered = self.exact.deliver_exact(token);
                if delivered {
                    self.deliveries.fetch_add(1, Ordering::Relaxed);
                }
                delivered
            }
            fn current_binding(&self) -> Option<ExecutorBinding> {
                self.exact.current_binding()
            }
        }

        let (_runtime, scheduler, kernel, member, _process, _generation) =
            test_carrier_graph_with_dispatcher!(72_432, SyscallDispatcher::new());
        let kick = Arc::new(Kick::default());
        let executor = scheduler.register_executor(kick.clone()).unwrap();
        let running = scheduler.take(&executor).unwrap();
        assert_eq!(kernel.wake_native_terminal_members(&member).unwrap(), 0);
        assert_eq!(kick.deliveries.load(Ordering::Relaxed), 0);

        // The native owner's publication is covered by the actual two-live-
        // thread exit_group test. Exercise its host adapter with a real loaded
        // scheduler binding, including a boundary owned by the cancelled
        // member itself after an in-zone thread switch.
        member.thread().control_slot().request_host_exit();
        let page = member.lifecycle_page();
        page.publish_exit_wait(
            carrick_core_abi::EntryMmKey::from_raw(member.shared().mm().id().raw()),
            0x1000,
        );
        assert_eq!(kernel.wake_native_terminal_members(&member).unwrap(), 1);
        assert_eq!(kick.deliveries.load(Ordering::Relaxed), 1);
        assert_eq!(kernel.wake_native_terminal_members(&member).unwrap(), 0);
        assert_eq!(kick.deliveries.load(Ordering::Relaxed), 1);
        scheduler
            .settle_failed(
                running,
                carrick_kernel::kernel::objects::ExecutionFailure::AddressSpaceRetired,
            )
            .unwrap();
        scheduler.unregister_executor(&executor).unwrap();
        scheduler.close();
    }

    /// #1666: a sibling owns exit_group while the leader is parked. The
    /// stopped backend exposes the carrier root left by EL1's leave-space;
    /// the host terminal must survive its save/load boundary with its MM.
    #[test]
    fn sibling_exit_group_terminal_save_keeps_process_translation() {
        use executor::TaskBindingResolver;
        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _: &mut dyn std::any::Any,
                _: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!()
            }
        }
        let dispatcher = SyscallDispatcher::new();
        let (runtime, scheduler, kernel, root, process, generation) =
            test_carrier_graph_with_dispatcher!(72_466, dispatcher);
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(72_467))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        let directory = runtime.persistent_bindings();
        let authority = directory
            .take_submission_authority(root.thread().key(), generation)
            .unwrap();
        let mut cpu = executor::tests::task_state(&sibling, 466);
        cpu.asid_generation = process.asid_generation();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &mut cpu.cpu else {
            unreachable!()
        };
        Arc::make_mut(registers).asid_generation = process.asid_generation();
        let sibling_generation = sibling
            .thread()
            .publish_initial_task_state(cpu.clone())
            .unwrap();
        let sibling_binding = executor::tests::hvpatch_test_binding(&sibling, &cpu, 466);
        let dormant = directory
            .prepare_submission(
                &scheduler,
                executor::TaskSubmissionShape::SameTaskSibling {
                    grant: (root.thread().key(), generation),
                },
                Some(&authority),
                Arc::clone(sibling.thread()),
                sibling_generation,
                Arc::clone(&sibling_binding),
            )
            .unwrap();
        executor::tests::activate_hvpatch_test_submission(
            dormant,
            &scheduler,
            &sibling,
            &cpu,
            sibling_generation,
            &sibling_binding,
        );
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let leader = scheduler.take(&registration).unwrap();
        assert_eq!(leader.thread().key(), root.thread().key());
        scheduler
            .settle_blocked(
                leader,
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            )
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        assert_eq!(running.thread().key(), sibling.thread().key());
        assert!(root.exact_thread_is_live());

        let tid = sibling.thread().registry_id();
        let registry = Arc::new(ThreadRegistry::new(root.thread().registry_id()));
        registry.register_child_with_tid(tid, 0);
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry,
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(sibling.thread())),
            Some(process.pid()),
            sibling.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(sibling.retain_exact());
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let binding = continuation::HvpatchTaskBinding::new_with_stage1_mm(
            executor::TaskLoadIdentity {
                abi: cpu.cpu.guest_abi(),
                version: cpu.cpu.version(),
                mm: cpu.mm,
                asid_generation: cpu.asid_generation,
            },
            Arc::new(continuation::HvpatchTaskQuantum::new(
                Box::new(NeverPolled),
                job.completion.clone(),
            )),
            Box::new(()),
            process.stage1_mm_lease().unwrap(),
        )
        .unwrap();
        let binding = Arc::new(binding);
        let expected = binding.stage1_ttbr0().unwrap();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &mut cpu.cpu else {
            unreachable!()
        };
        let registers = Arc::make_mut(registers);
        registers.ttbr0 = carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE;
        registers.ttbr1 = registers.ttbr0;
        let mut engine = CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(cpu.cpu.clone()),
            next_syscall: Some(carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::syscall::nr::EXIT_GROUP,
                native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::EXIT_GROUP.raw()),
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                args: [23, 0, 0, 0, 0, 0],
            }),
            ..Default::default()
        };
        let reject_descendant = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: Some(&registration),
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: Some(&authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        control.binding = Some(&binding);
        assert!(sibling.exact_thread_is_live());
        kernel
            .dispatcher
            .capture_kernel_context(sibling.thread().key().tid)
            .expect("live sibling before production poll");
        let exit = job.poll(&mut engine, &mut control);
        assert!(
            matches!(
                exit,
                executor::ExecutorExit::Yielded | executor::ExecutorExit::Blocked(_)
            ),
            "{exit:?}"
        );
        let terminal = match &job.phase {
            HvpatchProductionPhase::TerminalProcessDrain { terminal, .. } => terminal,
            HvpatchProductionPhase::RetainedMemoryRetry { action } => match action.as_ref() {
                RetainedMemoryAction::ProcessFinish { terminal, .. } => terminal,
                _ => panic!("unexpected retained action"),
            },
            phase => panic!("unexpected phase {}", phase.probe_ordinal()),
        };
        match terminal {
            PersistentTerminal::Outcome {
                outcome: VcpuLoopOutcome::ProcessExit(run),
                ..
            } => assert_eq!(run.exit_code, 23),
            PersistentTerminal::Error(error) => panic!("exit_group failed: {error}"),
            _ => panic!("exit_group did not retain its process result"),
        }
        // Consume the production save authority before the next load. Main
        // has none and snapshots the maintenance-root hardware instead.
        let snapshots = std::cell::Cell::new(0);
        let residency = binding.take_cpu_save().map(|save| {
            save.into_residency(&binding, || {
                snapshots.set(snapshots.get() + 1);
                engine.snapshot_guest_state_for_publication()
            })
            .unwrap()
        });
        let saved = match residency {
            Some(executor::residency::TaskCpuResidency::Materialized(saved)) => saved,
            None => engine.snapshot_guest_state_for_publication().unwrap(),
            _ => panic!("terminal save must force materialization, even on the same executor"),
        };
        let loaded = carrick_kernel::kernel::objects::MigratableTaskState { cpu: saved, ..cpu };
        binding
            .validate_state(&loaded)
            .expect("terminal load must retain its process TTBR pair");
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &loaded.cpu else {
            unreachable!()
        };
        assert_eq!((registers.ttbr0, registers.ttbr1), (expected, expected));
        assert_eq!(
            snapshots.get(),
            1,
            "one full snapshot per terminal suspension"
        );
        let mut stale = loaded.cpu.clone();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &mut stale else {
            unreachable!()
        };
        Arc::make_mut(registers).asid_generation += 1;
        assert!(
            continuation::quantum::TaskCpuSave::Terminal
                .into_residency(&binding, || Ok(stale))
                .is_err(),
            "MM composition must not launder a stale saved generation"
        );
        let lease = control.submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler.settle_exited(running).unwrap();
        scheduler.unregister_executor(&registration).unwrap();
        scheduler.close();
    }

    /// #1709: native `exit_group` cancels a sibling (`host_exit_requested` +
    /// `caller_reserved`) before crossing `NativeRootExit`, so
    /// `kernel.process_exiting()` is still false on the host. When an
    /// in-flight task reservation (`reserve_fork`) makes `exit_exact_thread`
    /// return `TaskBusy`, `settle_persistent_thread_exit` parks the sibling in
    /// `HvpatchProductionPhase::RetryThreadExit` over the maintenance root
    /// left by EL1's `leave_space`. That phase must materialize terminal CPU
    /// state from its `Stage1MmLease`, then finish `ThreadDone` once the
    /// reservation drops.
    #[test]
    fn retry_thread_exit_terminal_save_keeps_process_translation() {
        retry_thread_exit_terminal_save(None);
    }

    #[test]
    fn serial_host_unkeyed_thread_exit_retry_parks_on_exact_memory_owner() {
        use carrick_el1_linux::mm_portal::test_support::Region;
        let region = Region::new();
        assert!(
            region
                .portal_slots()
                .bind_carrier(NonZeroU64::new(1709).unwrap())
        );
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.ptr.as_ptr());
        crate::host_globals_tests::with_test_zone(carrick_el1_abi::zone_tables().unwrap(), || {
            retry_thread_exit_terminal_save(Some(&region));
        });
    }

    fn retry_thread_exit_terminal_save(
        owner_region: Option<&carrick_el1_linux::mm_portal::test_support::Region>,
    ) {
        use carrick_core::terminal::{Live, Process, RetirementVerdict, TerminalCustody};
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        use executor::TaskBindingResolver;
        use std::num::NonZeroU64;

        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _: &mut dyn std::any::Any,
                _: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!()
            }
        }

        let dispatcher = SyscallDispatcher::new();
        let (runtime, scheduler, kernel, root, process, generation) =
            test_carrier_graph_with_dispatcher!(72_468, dispatcher);
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::THREAD
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(72_469))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();

        let directory = runtime.persistent_bindings();
        let authority = directory
            .take_submission_authority(root.thread().key(), generation)
            .unwrap();
        let mut cpu = executor::tests::task_state(&sibling, 468);
        cpu.asid_generation = process.asid_generation();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &mut cpu.cpu else {
            unreachable!()
        };
        Arc::make_mut(registers).asid_generation = process.asid_generation();
        let sibling_generation = sibling
            .thread()
            .publish_initial_task_state(cpu.clone())
            .unwrap();
        let sibling_binding = executor::tests::hvpatch_test_binding(&sibling, &cpu, 468);
        let dormant = directory
            .prepare_submission(
                &scheduler,
                executor::TaskSubmissionShape::SameTaskSibling {
                    grant: (root.thread().key(), generation),
                },
                Some(&authority),
                Arc::clone(sibling.thread()),
                sibling_generation,
                Arc::clone(&sibling_binding),
            )
            .unwrap();
        executor::tests::activate_hvpatch_test_submission(
            dormant,
            &scheduler,
            &sibling,
            &cpu,
            sibling_generation,
            &sibling_binding,
        );
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let leader = scheduler.take(&registration).unwrap();
        assert_eq!(leader.thread().key(), root.thread().key());
        scheduler
            .settle_blocked(
                leader,
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            )
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        assert_eq!(running.thread().key(), sibling.thread().key());

        // Hold an exclusive task-graph reservation so nonfinal thread
        // retirement returns `TaskBusy` while `process_exiting()` is false.
        let reserved_fork =
            root.kernel()
                .reserve_fork(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::empty(),
                    )
                    .unwrap(),
                    "in-flight fork".to_owned(),
                    None,
                )
                .unwrap();

        let page = root.lifecycle_page();
        let member = sibling.thread().control_slot();
        let birth = member.host_birth_identity().unwrap();
        let closing = TerminalCustody::<Process, Live>::begin_exit(
            TerminalCustody::<Process, Live>::close_admission(&*page),
            root.task().key(),
            AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x10000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::new(root.shared().mm().id().raw()).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::new(1).unwrap()),
            },
            carrick_sched_core::process::TerminationStatus::SUCCESS,
        )
        .unwrap();
        let RetirementVerdict::CancelMembers { .. } = closing.cancel_members(vec![], vec![birth])
        else {
            panic!("exit_group owns member cancellation");
        };
        member.request_host_exit();
        assert!(
            !kernel.process_exiting(),
            "native Closing precedes host process_exiting() publication"
        );

        let tid = sibling.thread().registry_id();
        let registry = Arc::new(ThreadRegistry::new(root.thread().registry_id()));
        registry.register_child_with_tid(tid, 0);
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry.clone(),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(sibling.thread())),
            Some(process.pid()),
            sibling.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(sibling.retain_exact());
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let result = job.terminal_settlement.result.clone();
        let binding = Arc::new(
            continuation::HvpatchTaskBinding::new_with_stage1_mm(
                executor::TaskLoadIdentity {
                    abi: cpu.cpu.guest_abi(),
                    version: cpu.cpu.version(),
                    mm: cpu.mm,
                    asid_generation: cpu.asid_generation,
                },
                Arc::new(continuation::HvpatchTaskQuantum::new(
                    Box::new(NeverPolled),
                    job.completion.clone(),
                )),
                Box::new(()),
                process.stage1_mm_lease().unwrap(),
            )
            .unwrap(),
        );
        let expected = binding.stage1_ttbr0().unwrap();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &mut cpu.cpu else {
            unreachable!()
        };
        let registers = Arc::make_mut(registers);
        registers.ttbr0 = carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE;
        registers.ttbr1 = registers.ttbr0;
        let mut engine = CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(cpu.cpu.clone()),
            ..Default::default()
        };
        let reject_descendant = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: Some(&registration),
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: Some(&authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        control.binding = Some(&binding);

        let exit = job.poll(&mut engine, &mut control);
        assert!(
            matches!(
                exit,
                executor::ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::ChildState
                )
            ),
            "{exit:?}"
        );
        assert!(matches!(
            job.phase,
            HvpatchProductionPhase::RetryThreadExit { code: 0 }
        ));
        assert!(
            !job.phase.is_terminal_transition(),
            "RetryThreadExit is a member exit retry, not a drain owner"
        );

        let snapshots = std::cell::Cell::new(0);
        let residency = binding.take_cpu_save().map(|save| {
            save.into_residency(&binding, || {
                snapshots.set(snapshots.get() + 1);
                engine.snapshot_guest_state_for_publication()
            })
            .unwrap()
        });
        let saved = match residency {
            Some(executor::residency::TaskCpuResidency::Materialized(saved)) => saved,
            None => engine.snapshot_guest_state_for_publication().unwrap(),
            _ => panic!("RetryThreadExit save must force materialization"),
        };
        let loaded = carrick_kernel::kernel::objects::MigratableTaskState { cpu: saved, ..cpu };
        binding
            .validate_state(&loaded)
            .expect("RetryThreadExit load must retain its process TTBR pair");
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(registers) = &loaded.cpu else {
            unreachable!()
        };
        assert_eq!((registers.ttbr0, registers.ttbr1), (expected, expected));
        assert_eq!(
            snapshots.get(),
            1,
            "one full snapshot per terminal suspension"
        );

        if let Some(region) = owner_region {
            use carrick_el1_linux::mm_portal::{
                MmPortal,
                test_support::{ROOT, VA, admit_notified, nodes},
            };
            let zone = region.zone();
            let mm = admit_notified(region, sibling.shared().mm().id().raw(), ROOT, 1, 0);
            let view = nodes(region);
            let portal = MmPortal::new(
                NonZeroU64::new(1709).unwrap(),
                region.table(),
                &zone.spaces,
                &view,
            )
            .with_zone(zone)
            .unwrap();
            let handle = portal.admitted_handle(mm, 0).unwrap();
            let index = zone.spaces.find(mm.raw()).unwrap();
            zone.spaces.raise(index);
            let wait = portal
                .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Gate)
                .unwrap()
                .unwrap();
            registry.set_clear_child_tid(tid, VA);
            engine.guest_memory.insert(VA, vec![1; 4]);
            engine.copyout_owner_probe = Some(CopyoutOwnerProbe::new(wait, zone));
            assert_eq!(
                job.state.zone_mm, None,
                "cancellation precedes first zone refresh"
            );
            let parked = job
                .poll_with_engine_typed(&mut engine, &mut control)
                .expect("terminal member wait must use its retained MM before first zone entry");
            let executor::ExecutorExit::BlockedContinuation {
                continuation,
                vfork_activation: None,
            } = parked
            else {
                panic!("terminal memory owner did not park: {parked:?}")
            };
            let record = continuation.zone_wait().unwrap().record;
            assert_eq!(zone.live(record).unwrap().identity().mm, mm.raw());
            assert!(sibling.exact_thread_is_live());
            assert!(root.exact_thread_is_live());
            assert_eq!(engine.guest_memory[&VA], [1; 4]);
            assert_eq!(engine.prepared_commits, 0);
            let service = carrick_kernel::kernel::continuation::CarrierWaitService::new(
                Arc::clone(&scheduler),
            );
            let mut wait_registration = service.prepare_registration(&continuation);
            service.enroll(&mut wait_registration).unwrap();
            let lease = control.submission.take_execution_lease().unwrap();
            running.restore_lease(lease).unwrap();
            scheduler
                .settle_blocked_continuation(running, *continuation, wait_registration)
                .unwrap();
            assert_eq!(scheduler.queued_len(), 0, "the gate still owns the wait");
            let publisher = Arc::clone(&scheduler);
            carrick_kernel::el1_zone::with_test_handback_publisher(
                Arc::new(move |event| {
                    if let carrick_kernel::el1_zone::HandbackEvent::Ready(record) = event {
                        publisher.publish_zone_handback(record);
                    }
                }),
                || {
                    carrick_el1_linux::sched::object_wait::space_access(
                        zone,
                        carrick_sched_core::SlotId::new(1),
                    )
                    .lower(index);
                    carrick_kernel::el1_zone::hand_back_completions();
                },
            );
            running = scheduler
                .try_take(&registration)
                .unwrap()
                .expect("owner release wakes the retained member");
            assert_eq!(running.thread_key(), sibling.thread().key());
            control.submission.authority =
                executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease()));
        }
        drop(reserved_fork);
        let resumed = job.poll(&mut engine, &mut control);
        assert!(
            matches!(resumed, executor::ExecutorExit::Exited),
            "{resumed:?}"
        );
        job.after_terminal_settlement();
        assert!(matches!(
            result.take_published(),
            Some(Ok(VcpuLoopOutcome::ThreadDone))
        ));
        assert!(member.host_retirement().is_some());
        if owner_region.is_some() {
            assert_eq!(
                engine.prepared_attempts, 2,
                "one refusal, one successful preparation"
            );
            assert_eq!(
                engine.prepared_commits, 1,
                "commit the retained clear exactly once"
            );
            assert_eq!(
                engine.guest_memory[&carrick_el1_linux::mm_portal::test_support::VA],
                [0; 4]
            );
        }

        let lease = control.submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler.settle_exited(running).unwrap();
        scheduler.unregister_executor(&registration).unwrap();
        scheduler.close();
    }

    /// #1709: `RetryThreadExit` must NOT be classified as
    /// `is_terminal_transition()`: a peer's `exit_group` or `execve` drain can
    /// overtake the parked member, which must retire as `ThreadDone` at the
    /// loop top (`binding.rs` `process_exiting()` gate) and through
    /// `after_reaped_settlement` (`publish_lost_claim_terminal_result`) without
    /// hitting the terminal-owner `carrick_fatal!`.
    #[test]
    fn retry_thread_exit_remains_non_terminal_transition_for_peer_drain() {
        assert!(!HvpatchProductionPhase::RetryThreadExit { code: 0 }.is_terminal_transition());
        assert!(HvpatchProductionPhase::RetryThreadExit { code: 0 }.needs_terminal_cpu_save());

        for settle_via_reap in [false, true] {
            let (_runtime, scheduler, kernel, root, process, _generation) =
                test_carrier_graph_with_dispatcher!(72_470, SyscallDispatcher::new());
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            let tid = ThreadId::synthetic_for_tests(72_471);
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(tid)
                .unwrap()
                .commit()
                .unwrap()
                .into_context()
                .unwrap();
            let registry = Arc::new(ThreadRegistry::new(root.thread().registry_id()));
            registry.register_child_with_tid(tid, 0);
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                registry,
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(sibling.thread())),
                Some(process.pid()),
                sibling.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(sibling.retain_exact());
            let mut job = suffix_failure_test_job(
                &kernel,
                state,
                HvpatchProductionPhase::RetryThreadExit { code: 7 },
                None,
            );
            let result = job.terminal_settlement.result.clone();

            assert_eq!(
                kernel
                    .try_claim_persistent_process_exit(root.thread().registry_id())
                    .unwrap()
                    .claim,
                ProcessExitClaim::Owner
            );
            kernel.begin_process_exit();
            assert!(kernel.process_exiting());

            if settle_via_reap {
                job.after_reaped_settlement();
            } else {
                let registration = scheduler
                    .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                    .unwrap();
                let mut running = scheduler.take(&registration).unwrap();
                let reject_descendant = |_, _| unreachable!();
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &reject_descendant,
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let need_resched = std::sync::atomic::AtomicBool::new(false);
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                let mut engine = CrashCaptureTestEngine::default();
                let exit = job.poll(&mut engine, &mut control);
                assert!(matches!(exit, executor::ExecutorExit::Exited), "{exit:?}");
                assert!(
                    job.state.guest_execution.is_none(),
                    "losing RetryThreadExit member must finish before MM executor registration"
                );
                job.after_terminal_settlement();
                let lease = control.submission.take_execution_lease().unwrap();
                running.restore_lease(lease).unwrap();
                scheduler.settle_exited(running).unwrap();
                scheduler.unregister_executor(&registration).unwrap();
            }

            assert!(matches!(
                result.take_published(),
                Some(Ok(VcpuLoopOutcome::ThreadDone))
            ));
            scheduler.close();
        }
    }

    #[test]
    fn executor_failure_after_exit_group_keeps_thread_done_and_finishes_owner() {
        use carrick_core::terminal::{
            HostMemberObservation, Live, Process, RetirementVerdict, TerminalCustody,
        };
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        use std::num::NonZeroU64;

        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_435, SyscallDispatcher::new());
        root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
        let tid = ThreadId::synthetic_for_tests(72_436);
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::VM
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::THREAD,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(tid)
            .unwrap()
            .commit()
            .unwrap()
            .into_context()
            .unwrap();
        let registry = Arc::new(ThreadRegistry::new(ThreadId::synthetic_for_tests(72_435)));
        registry.register_child_with_tid(tid, 0);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry.clone(),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(sibling.thread())),
            Some(process.pid()),
            sibling.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            kicker.clone(),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(sibling.retain_exact());
        let mut participation = kernel
            .dispatcher
            .enter_mm_executor_for_thread(
                Some(Arc::clone(sibling.thread())),
                kicker,
                tid,
                test_execution_slot(),
            )
            .unwrap();
        let page = root.lifecycle_page();
        let member = sibling.thread().control_slot();
        let birth = member.host_birth_identity().unwrap();
        let closing = TerminalCustody::<Process, Live>::begin_exit(
            TerminalCustody::<Process, Live>::close_admission(&*page),
            root.task().key(),
            AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x10000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::new(root.shared().mm().id().raw()).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::new(1).unwrap()),
            },
            carrick_sched_core::process::TerminationStatus::SUCCESS,
        )
        .unwrap();
        let RetirementVerdict::CancelMembers { members, .. } =
            closing.cancel_members(vec![], vec![birth])
        else {
            panic!("exit_group owns member cancellation");
        };
        assert_eq!(
            kernel
                .try_claim_persistent_process_exit(ThreadId::synthetic_for_tests(72_435))
                .unwrap()
                .claim,
            ProcessExitClaim::Owner
        );
        // The exit owner retires the member's graph/lifecycle membership, then
        // removes the task. Its host job still owes withdrawal and a receipt.
        root.kernel().exit_thread(&sibling, None).unwrap();
        root.kernel()
            .exit_task(
                root.task().key().id,
                carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
        assert!(
            kernel
                .dispatcher
                .capture_kernel_context(sibling.thread().key().tid)
                .is_err()
        );
        let failure = state
            .service_threaded_syscall_for_executor_inner(
                &kernel,
                &mut CrashCaptureTestEngine::default(),
                carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: carrick_abi::syscall::nr::GETPID,
                    args: [0; 6],
                    guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::GETPID.raw()),
                },
                &mut participation,
                None,
            )
            .expect_err("exit_group removed the syscall caller before recapture");
        assert!(
            failure
                .to_string()
                .contains("capture mandatory syscall kernel context")
        );
        drop(participation);
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let result = job.terminal_settlement.result.clone();
        assert_eq!(
            job.after_executor_failure_settlement(failure.to_string()),
            continuation::ExecutorFailureSettlement::PublishCurrent
        );
        assert!(
            matches!(
                result.take_published(),
                Some(Ok(VcpuLoopOutcome::ThreadDone))
            ),
            "exit_group capture loser must settle as ThreadDone"
        );
        assert!(!registry.is_live(tid));
        assert!(
            member
                .host_retirement()
                .is_some_and(|receipt| receipt.acknowledges(birth))
        );
        let receipts = closing
            .observe_members(
                &*page,
                &members,
                &[],
                &[HostMemberObservation::Adopted { birth, member }],
            )
            .expect("exit_group owner must observe the losing member's retirement");
        assert!(
            closing.settle(&*page, receipts).is_ok(),
            "exit_group owner must complete"
        );
        scheduler.close();
    }

    #[test]
    fn lost_claim_without_context_publishes_configuration_error() {
        for executor_failed in [false, true] {
            let (_runtime, scheduler, kernel, root, process, _generation) =
                test_carrier_graph_with_dispatcher!(72_433, SyscallDispatcher::new());
            let tid = ThreadId::synthetic_for_tests(72_433);
            let state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(tid)),
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let result = job.terminal_settlement.result.clone();
            if executor_failed {
                assert_eq!(
                    kernel
                        .try_claim_persistent_process_exit(ThreadId::synthetic_for_tests(72_434))
                        .unwrap()
                        .claim,
                    ProcessExitClaim::Owner
                );
                assert_eq!(
                    job.after_executor_failure_settlement("injected executor failure".into()),
                    continuation::ExecutorFailureSettlement::PublishCurrent
                );
            } else {
                job.after_reaped_settlement();
            }
            assert!(matches!(
                result.take_published(),
                Some(Err(RuntimeError::Configuration(message)))
                    if message == "losing member lost exact host retirement context"
            ));
            assert!(!job.state.thread_exit_withdrawn);
            assert!(root.thread().control_slot().host_retirement().is_none());
            scheduler.close();
        }
    }

    #[test]
    fn classified_fault_default_loses_to_sibling_exit_group_and_settles() {
        for terminal_preempts in [false, true] {
            let (_runtime, scheduler, kernel, root, process, _generation) =
                test_carrier_graph_with_dispatcher!(72_435, SyscallDispatcher::new());
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            let sibling_tid = ThreadId::synthetic_for_tests(72_436);
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(sibling_tid)
                .unwrap()
                .commit()
                .unwrap()
                .start_thread()
                .unwrap()
                .into_context();
            assert_eq!(root.task().threads().len(), 2);
            let control = root.thread().control_slot();
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
            custody.commit_registration();
            custody.commit_native_signal_owner();
            control.publish_synchronous_fault(
                carrick_personality_linux::signal::policy::Signal::SEGV,
                1,
                0x1234_5000,
            );
            // exit_group's production claim is held by the other live member.
            let winner = kernel
                .try_claim_persistent_process_exit(sibling_tid)
                .unwrap();
            assert_eq!(winner.claim, ProcessExitClaim::Owner);
            control.synchronous_fault_default();
            let tid = ThreadId::synthetic_for_tests(72_435);
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(tid)),
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(root.retain_exact());
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let mut engine = CrashCaptureTestEngine::default();
            if terminal_preempts {
                kernel.begin_process_exit();
                let reject_descendant = |_, _| unreachable!();
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: None,
                    scheduler: &scheduler,
                    publish_test_descendant: &reject_descendant,
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::new(None),
                    exec_replacement: None,
                };
                let need_resched = std::sync::atomic::AtomicBool::new(false);
                let mut quantum =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                assert!(matches!(
                    job.poll_with_engine(&mut engine, &mut quantum).unwrap(),
                    executor::ExecutorExit::Exited
                ));
            } else {
                // Use the same default consumer and terminal entry as poll_with_engine.
                let outcome = super::super::signal::deliver_fault_signal(
                    &kernel,
                    &root,
                    &mut engine,
                    tid,
                    kernel.fatal_signal.current_generation(),
                    super::super::signal::FaultSignal {
                        // The published verdict, not these stale host values,
                        // owns the final signal and siginfo.
                        signum: 7,
                        si_code: 2,
                        si_addr: 0xdead,
                        interrupted_pc: None,
                    },
                    0,
                )
                .unwrap()
                .expect("default fault must produce terminal outcome");
                assert!(
                    control.synchronous_fault().is_none(),
                    "host consumes the default payload"
                );
                assert_eq!(engine.native_owner_cancellations, 0, "no native re-entry");
                assert!(
                    matches!(outcome, VcpuLoopOutcome::ProcessExit(ref result) if result.terminating_signal == Some(11))
                );
                let fatal = kernel
                    .fatal_signal
                    .recorded_for(kernel.fatal_signal.current_generation())
                    .unwrap();
                assert_eq!((fatal.signo, fatal.code, fatal.addr), (11, 1, 0x1234_5000));
                assert!(matches!(
                    job.enter_terminal_with_outcome(&mut engine, outcome),
                    executor::ExecutorExit::Exited
                ));
            }
            assert!(
                control.synchronous_fault().is_none(),
                "terminal preemption must consume the default payload too"
            );
            assert_eq!(engine.native_owner_cancellations, 0, "no native re-entry");
            assert!(matches!(job.phase, HvpatchProductionPhase::Complete));
            assert!(
                matches!(job.terminal_result, Some(Ok(VcpuLoopOutcome::ThreadDone))),
                "loser must not publish a competing process exit"
            );
            assert_eq!(
                kernel
                    .try_claim_persistent_process_exit(sibling_tid)
                    .unwrap()
                    .claim,
                ProcessExitClaim::Owner
            );
            assert!(root.kernel().task_key_is_live(sibling.task().key()));
            scheduler.close();
        }
    }

    #[test]
    fn retired_host_wait_finishes_only_its_thread_without_guest_return() {
        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_431, SyscallDispatcher::new());
        let tid = ThreadId::synthetic_for_tests(72_431);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            kicker,
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        // No engine is supplied to this routing boundary: retiring the member
        // must not complete a syscall or write any guest registers/memory.
        let routed = job.route_poll_result(Err(ProductionHvpatchPollError::Runtime(
            RuntimeError::Dispatch(carrick_kernel::dispatch::DispatchError::HostWaitRetired),
        )));
        assert!(matches!(routed, Ok(executor::ExecutorExit::Exited)));
        assert!(matches!(job.phase, HvpatchProductionPhase::Complete));
        assert!(matches!(
            job.terminal_result,
            Some(Ok(VcpuLoopOutcome::ThreadDone))
        ));
        assert!(
            matches!(
                job.terminal_runtime,
                PersistentTerminalRuntimeState::Resident
            ),
            "member retirement must not start process-wide terminal work"
        );
        scheduler.close();
    }

    #[derive(Clone, Copy)]
    enum DirectoryPhysicalScenario {
        CustodyOnly,
        KillParked,
        KillDuringEnrollment,
        KillDuringPreparation,
        NonLeaderKillParked,
        NonLeaderKillDuringEnrollment,
        ReleaseParked,
        ReleaseDuringEnrollment,
    }

    #[test]
    fn serial_host_directory_physical_dependency_sigkill_uses_owner_physical_resume() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::KillParked);
    }

    #[test]
    fn serial_host_directory_physical_sigkill_during_enrollment_precedes_ready_retry() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::KillDuringEnrollment);
    }

    #[test]
    fn serial_host_directory_physical_nonleader_process_sigkill_precedes_ready_retry() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::NonLeaderKillParked);
    }

    #[test]
    fn serial_host_directory_physical_nonleader_process_sigkill_during_enrollment() {
        exercise_directory_physical_resume(
            DirectoryPhysicalScenario::NonLeaderKillDuringEnrollment,
        );
    }

    #[test]
    fn serial_host_directory_physical_resume_releases_writer_before_retry() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::ReleaseParked);
    }

    #[test]
    fn serial_host_directory_physical_immediate_resume_releases_writer_before_retry() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::ReleaseDuringEnrollment);
    }

    #[test]
    fn serial_host_directory_physical_kill_after_ready_before_effect_admission() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::KillDuringPreparation);
    }

    #[test]
    fn serial_host_directory_shared_route_transfers_only_dependency_custody() {
        exercise_directory_physical_resume(DirectoryPhysicalScenario::CustodyOnly);
    }

    /// Real dispatch, scheduler, retained directory operation and content writer.
    /// Only the engine and the enrollment interleaving are test-controlled.
    fn exercise_directory_physical_resume(scenario: DirectoryPhysicalScenario) {
        use carrick_aarch64::code_content::{CodeContent, ContentError, PendingContentWrite};
        use carrick_guest_mem::{GuestVa, OwnedMemoryWait, PhysicalMemoryWait};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct EnrollmentHook {
            wait: OwnedMemoryWait,
            hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        }
        impl std::fmt::Debug for EnrollmentHook {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("EnrollmentHook")
                    .field("wait", &self.wait)
                    .finish_non_exhaustive()
            }
        }
        impl PhysicalMemoryWait for EnrollmentHook {
            fn is_ready(&self) -> bool {
                self.wait.0.is_ready()
            }
            fn enroll(
                &self,
                wake: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                let enrollment = self.wait.0.enroll(wake);
                if let Some(hook) = self.hook.lock().take() {
                    hook();
                }
                // Preserve the pre-hook sample: runtime must also handle release
                // between enrollment and its subsequent readiness check.
                enrollment
            }
        }
        let during_preparation =
            matches!(scenario, DirectoryPhysicalScenario::KillDuringPreparation);
        let kill_pending = matches!(
            scenario,
            DirectoryPhysicalScenario::KillParked
                | DirectoryPhysicalScenario::KillDuringEnrollment
                | DirectoryPhysicalScenario::KillDuringPreparation
                | DirectoryPhysicalScenario::NonLeaderKillParked
                | DirectoryPhysicalScenario::NonLeaderKillDuringEnrollment
        );
        let during_enrollment = matches!(
            scenario,
            DirectoryPhysicalScenario::KillDuringEnrollment
                | DirectoryPhysicalScenario::KillDuringPreparation
                | DirectoryPhysicalScenario::NonLeaderKillDuringEnrollment
                | DirectoryPhysicalScenario::ReleaseDuringEnrollment
        );
        let non_leader = matches!(
            scenario,
            DirectoryPhysicalScenario::NonLeaderKillParked
                | DirectoryPhysicalScenario::NonLeaderKillDuringEnrollment
        );
        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        crate::host_globals_tests::with_test_zone(carrick_el1_abi::zone_tables().unwrap(), || {
            let lower = tempfile::tempdir().unwrap();
            std::fs::create_dir(lower.path().join("stdlib")).unwrap();
            std::fs::write(lower.path().join("stdlib/module.py"), b"").unwrap();
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.set_rootfs_layer(
                carrick_vfs::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap(),
            );
            let (runtime, scheduler, kernel, root, process, generation) =
                test_carrier_graph_with_dispatcher!(72_759, dispatcher);
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::FILES,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(72_760))
                .unwrap()
                .commit()
                .unwrap()
                .start_thread()
                .unwrap()
                .into_context();
            let registration = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .unwrap();
            let (root, sibling, generation) = if non_leader {
                use executor::TaskBindingResolver;
                let directory = runtime.persistent_bindings();
                let authority = directory
                    .take_submission_authority(root.thread().key(), generation)
                    .unwrap();
                let state = executor::tests::task_state(&sibling, 759);
                let child_generation = sibling
                    .thread()
                    .publish_initial_task_state(state.clone())
                    .unwrap();
                let binding = executor::tests::hvpatch_test_binding(&sibling, &state, 759);
                let dormant = directory
                    .prepare_submission(
                        &scheduler,
                        executor::TaskSubmissionShape::SameTaskSibling {
                            grant: (root.thread().key(), generation),
                        },
                        Some(&authority),
                        Arc::clone(sibling.thread()),
                        child_generation,
                        Arc::clone(&binding),
                    )
                    .unwrap();
                executor::tests::activate_hvpatch_test_submission(
                    dormant,
                    &scheduler,
                    &sibling,
                    &state,
                    child_generation,
                    binding.as_ref(),
                );
                directory.restore_submission_authority(authority).unwrap();
                // Keep the live carrier-owned leader parked while the sibling
                // executes. Its signal mask still owns process-directed kill.
                let leader = scheduler
                    .try_take(&registration)
                    .unwrap()
                    .expect("leader runnable");
                assert_eq!(leader.thread().key(), root.thread().key());
                scheduler
                    .settle_blocked(
                        leader,
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    )
                    .unwrap();
                (sibling, root, child_generation)
            } else {
                (root, sibling, generation)
            };
            assert!(sibling.exact_thread_is_live());
            if non_leader {
                assert_ne!(root.thread().key().tid.raw(), root.task().key().id.raw());
                assert_eq!(
                    sibling.thread().key().tid.raw(),
                    sibling.task().key().id.raw()
                );
                assert!(!sibling.thread().control_slot().native_signal_owner());
                assert!(
                    !sibling
                        .thread()
                        .blocked_mask()
                        .contains(carrick_abi::LINUX_SIGKILL)
                );
            }
            let tid = root.thread().registry_id();
            let registry = Arc::new(ThreadRegistry::new(tid));
            let futex = Arc::new(FutexTable::new());
            let mut path =
                carrick_kernel::dispatch::LinearMemory::new(0x400000, b"/stdlib\0".to_vec());
            let reporter = crate::compat::CompatReporter::default();
            let open = SyscallRequest::new(
                carrick_abi::syscall::nr::OPENAT.raw(),
                crate::compat::SyscallArgs([
                    carrick_abi::LINUX_AT_FDCWD,
                    0x400000,
                    carrick_abi::LINUX_O_DIRECTORY,
                    0,
                    0,
                    0,
                ]),
            );
            let DispatchOutcome::Returned { value: fd } = kernel
                .dispatcher
                .dispatch_threaded(
                    &root,
                    open,
                    &mut path,
                    &reporter,
                    ThreadCtx::new(tid, &registry, &futex),
                )
                .unwrap()
            else {
                panic!("open directory")
            };
            let content = Arc::new(CodeContent::new(4096));
            let mut executing = content.observe(0, 4).unwrap();
            executing.begin_execution().unwrap();
            let reader = Arc::new(Mutex::new(Some(executing)));
            let physical = OwnedMemoryWait(Arc::new(
                PendingContentWrite::new(content.clone(), 0, 4096).unwrap(),
            ));
            assert_eq!(content.writer_count(), 1);
            assert_eq!(
                content.observe(0, 4).unwrap_err(),
                ContentError::WriteInProgress
            );
            let kill = {
                let context = Arc::new(root.retain_exact());
                move || {
                    let kill = carrick_kernel::kernel::LinuxSignal::for_signal_number(
                        carrick_abi::LINUX_SIGKILL,
                    )
                    .unwrap();
                    context.signal_authority().enqueue_task_standard(kill, None);
                    if non_leader {
                        assert_eq!(
                            carrick_kernel::kernel::continuation::owner_wait_cancellation(&context),
                            Some(carrick_kernel::kernel::continuation::OwnerWaitCancellation::Carrier),
                        );
                        assert!(
                            carrick_kernel::kernel::continuation::reserve_killable_wait_signal(
                                &context
                            )
                            .is_none(),
                            "the live unblocked leader owns process-signal delivery",
                        );
                    }
                    context.task().wake();
                }
            };
            let enrollment_kill = kill.clone();
            let enrollment_reader = reader.clone();
            let mut refusal = Some(OwnedMemoryWait(Arc::new(EnrollmentHook {
                wait: physical,
                hook: Mutex::new(Some(Box::new(move || {
                    if during_enrollment {
                        if kill_pending && !during_preparation {
                            enrollment_kill();
                        }
                        let executing = enrollment_reader.lock().take();
                        drop(executing);
                    }
                }))),
            })));
            let dependency = refusal.as_ref().unwrap().0.clone();
            let retries = Arc::new(AtomicUsize::new(0));
            let prepare_retries = retries.clone();
            let prepare_content = content.clone();
            let prepare_kill = kill.clone();
            let mut engine = CrashCaptureTestEngine {
                copyout_prepare: Some(Box::new(move || {
                    if let Some(wait) = refusal.take() {
                        return Some(wait);
                    }
                    prepare_retries.fetch_add(1, Ordering::SeqCst);
                    if during_preparation {
                        prepare_kill();
                    }
                    // The fatal race witness must reach its output/cursor checks
                    // independently of the writer-custody assertion.
                    if !kill_pending {
                        assert_eq!(
                            prepare_content.writer_count(),
                            0,
                            "runtime retained PendingContentWrite across re-preparation"
                        );
                        assert!(
                            prepare_content.observe(0, 4).is_ok(),
                            "sibling instruction observation still sees WriteInProgress"
                        );
                    }
                    None
                })),
                exec_support: true,
                snapshot_cpu: Some(executor::tests::task_state(&root, 759).cpu),
                ..Default::default()
            };
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) =
                engine.snapshot_cpu.as_mut().unwrap()
            else {
                unreachable!()
            };
            Arc::make_mut(cpu).syscall_continuation =
                Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                    sequence: 1,
                    state: 0,
                    trap_kind: 0,
                    response_action: 0,
                    flags: 0,
                    native_nr: 61,
                    args: [fd as u64, 0x410000, 4096, 0, 0, 0],
                    x8: 61,
                    resume_pc: 0x400004,
                    spsr: 0,
                    fp: 0,
                    lr: 0,
                    sp: 0x420000,
                    esr: 0,
                    return_value: 0,
                    resume_x16: 0,
                    resume_x17: 0,
                });
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::syscall::nr::GETDENTS64,
                args: [fd as u64, GuestVa::new(0x410000).raw(), 4096, 0, 0, 0],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(61),
            };
            let request = SyscallRequest::from_raw(frame);
            let mut running = scheduler
                .try_take(&registration)
                .unwrap()
                .expect("waiter runnable");
            assert_eq!(running.generation(), generation);
            let initial_lease = running.take_lease();
            let outcome = kernel
                .dispatcher
                .dispatch_threaded_prepared_with_mm_executor_and_lease(
                    &root,
                    PreparedSyscall {
                        request,
                        original_args: request.args,
                    },
                    &mut engine,
                    &reporter,
                    ThreadCtx::new(tid, &registry, &futex),
                    carrick_kernel::dispatch::routing::OrdinaryDispatchRoute {
                        host_wait: None,
                        lease: Some(&initial_lease),
                        mm_executor: None,
                    },
                )
                .unwrap();
            running.restore_lease(initial_lease).unwrap();
            assert!(matches!(outcome, DispatchOutcome::OutputSuspended(_)));
            if matches!(scenario, DirectoryPhysicalScenario::CustodyOnly) {
                let (wait, operation) = owner_copyin_route(outcome);
                assert_eq!(
                    Arc::strong_count(&dependency),
                    2,
                    "directory operation retained a second memory dependency"
                );
                drop((wait, operation));
                scheduler.settle_runnable_successor(running).unwrap();
                return;
            }
            drop(dependency);
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                registry,
                futex,
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(root.thread().clone()),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                VcpuThreadRegistry::default(),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(root.retain_exact());
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(Arc::clone(root.thread())),
                        Arc::clone(&state.kicker),
                        tid,
                        test_execution_slot(),
                    )
                    .unwrap(),
            );
            state.zone_mm = Some(root.shared().mm().id().raw());
            state.syscall_completion =
                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                    PreparedSyscall {
                        request,
                        original_args: request.args,
                    },
                    root.retain_exact(),
                    None,
                ));
            let (cell, injected) = ExecutionLeaseCell::injected();
            state.execution_lease = cell;
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let binding_state = executor::tests::task_state(&root, 759);
            let binding = executor::tests::hvpatch_test_binding(&root, &binding_state, 759);
            let publish = |_, _| Ok(());
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &publish,
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
                exec_replacement: None,
            };
            let _publication = injected.install(&mut submission.authority);
            let need_resched = AtomicBool::new(false);
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            control.binding = Some(&binding);
            let exit = job
                .route_outcome(&mut engine, &mut control, frame, outcome)
                .unwrap();
            if kill_pending || !during_enrollment {
                assert_eq!(
                    engine.prepared_commits, 0,
                    "fatal cancellation must precede output commit"
                );
            }
            let mut directory_cursor = |state: &ThreadRuntimeState<CrashCaptureTestEngine>| {
                kernel
                    .dispatcher
                    .dispatch_threaded(
                        &sibling,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::LSEEK.raw(),
                            crate::compat::SyscallArgs([
                                fd as u64,
                                0,
                                carrick_abi::LINUX_SEEK_CUR,
                                0,
                                0,
                                0,
                            ]),
                        ),
                        &mut path,
                        &reporter,
                        ThreadCtx::new(tid, &state.registry, &state.futex),
                    )
                    .unwrap()
            };
            let cursor = directory_cursor(&job.state);
            if kill_pending || !during_enrollment {
                assert_eq!(
                    cursor,
                    DispatchOutcome::Returned { value: 0 },
                    "suspension consumed the cursor"
                );
            }
            let (exit, mut settled) = if during_enrollment {
                (exit, running)
            } else {
                assert!(matches!(exit, executor::ExecutorExit::Blocked(_)));
                let lease = control.submission.take_execution_lease().unwrap();
                running.restore_lease(lease).unwrap();
                scheduler
                    .settle_blocked(
                        running,
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    )
                    .unwrap();
                assert_eq!(
                    scheduler.queued_len(),
                    0,
                    "physical dependency must remain blocked"
                );
                root.task().wake();
                assert_eq!(
                    scheduler.queued_len(),
                    0,
                    "nonfatal notifications cannot release the wait"
                );
                if kill_pending {
                    kill();
                }
                if !kill_pending || non_leader {
                    let executing = reader.lock().take();
                    drop(executing);
                }
                let mut resumed = scheduler
                    .try_take(&registration)
                    .unwrap()
                    .expect("release or SIGKILL must make the task runnable");
                control.submission.authority =
                    executor::ExecutionLeaseAuthoritySlot::from(Some(resumed.take_lease()));
                let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
                (exit, resumed)
            };
            assert_eq!(
                content.writer_count(),
                0,
                "resume must release retained writer custody"
            );
            assert!(content.observe(0, 4).is_ok());
            let cursor_after_resume = directory_cursor(&job.state);
            if kill_pending {
                assert_eq!(
                    cursor_after_resume,
                    DispatchOutcome::Returned { value: 0 },
                    "fatal cancellation advanced the shared cursor"
                );
            } else {
                assert!(
                    matches!(cursor_after_resume, DispatchOutcome::Returned { value } if value > 0)
                );
            }

            if !kill_pending {
                assert!(
                    matches!(exit, executor::ExecutorExit::Syscall),
                    "copyout must complete: {exit:?}"
                );
                assert_eq!(retries.load(Ordering::SeqCst), 1);
                assert_eq!(engine.prepared_commits, 1);
                assert!(
                    engine.guest_memory[&0x410000]
                        .windows(9)
                        .any(|bytes| bytes == b"module.py")
                );
                assert_eq!(engine.completed_syscalls.len(), 1);
                let lease = control.submission.take_execution_lease().unwrap();
                settled.restore_lease(lease).unwrap();
                scheduler.settle_exited(settled).unwrap();
                scheduler.unregister_executor(&registration).unwrap();
                scheduler.close();
                return;
            }
            assert!(
                matches!(exit, executor::ExecutorExit::Yielded),
                "terminal drain handoff: {exit:?}"
            );
            assert!(job.phase.is_terminal_transition());
            let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
            assert!(
                matches!(exit, executor::ExecutorExit::Exited),
                "SIGKILL must terminate: {exit:?}"
            );
            assert_eq!(
                retries.load(Ordering::SeqCst),
                usize::from(during_preparation),
                "fatal cancellation must precede re-preparation"
            );
            assert_eq!(engine.prepared_commits, 0);
            assert!(!engine.guest_memory.contains_key(&0x410000));
            let Some(Ok(VcpuLoopOutcome::ProcessExit(run))) = &job.terminal_result else {
                panic!("SIGKILL did not publish process termination");
            };
            assert_eq!(run.terminating_signal, Some(carrick_abi::LINUX_SIGKILL));
            assert!(!root.kernel().task_key_is_live(root.task().key()));
            let lease = control.submission.take_execution_lease().unwrap();
            settled.restore_lease(lease).unwrap();
            scheduler.settle_exited(settled).unwrap();
            let executing = reader.lock().take();
            drop(executing);
            assert_eq!(
                scheduler.queued_len(),
                0,
                "late physical notification resurrected a dead task"
            );
            scheduler.unregister_executor(&registration).unwrap();
            scheduler.close();
        });
    }

    #[derive(Clone, Copy)]
    enum OwnerPhysicalScenario {
        KillParked,
        KillDuringEnrollment,
        KillDuringPreparation,
        NonLeaderKillParked,
        NonLeaderKillDuringEnrollment,
        ReservedLeaderKillParked,
        ReservedLeaderKillDuringEnrollment,
        ReleaseParked,
        ReleaseDuringEnrollment,
    }

    #[test]
    fn serial_host_owner_physical_dependency_sigkill_uses_owner_physical_resume() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::KillParked);
    }

    #[test]
    fn serial_host_owner_physical_sigkill_during_enrollment_precedes_ready_retry() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::KillDuringEnrollment);
    }

    #[test]
    fn serial_host_owner_physical_kill_after_ready_before_effect_admission() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::KillDuringPreparation);
    }

    #[test]
    fn serial_host_owner_physical_nonleader_process_sigkill_precedes_ready_retry() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::NonLeaderKillParked);
    }

    #[test]
    fn serial_host_owner_physical_nonleader_process_sigkill_during_enrollment() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::NonLeaderKillDuringEnrollment);
    }

    #[test]
    fn serial_host_owner_physical_reserved_leader_kill_stops_parked_sibling() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::ReservedLeaderKillParked);
    }

    #[test]
    fn serial_host_owner_physical_reserved_leader_kill_stops_ready_sibling() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::ReservedLeaderKillDuringEnrollment);
    }

    #[test]
    fn serial_host_owner_physical_resume_releases_writer_before_retry() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::ReleaseParked);
    }

    #[test]
    fn serial_host_owner_physical_immediate_resume_releases_writer_before_retry() {
        exercise_owner_physical_resume(OwnerPhysicalScenario::ReleaseDuringEnrollment);
    }

    /// Real pipe2 dispatch, scheduler and content writer.
    /// Only the engine and the enrollment interleaving are test-controlled.
    fn exercise_owner_physical_resume(scenario: OwnerPhysicalScenario) {
        use carrick_aarch64::code_content::{CodeContent, ContentError, PendingContentWrite};
        use carrick_guest_mem::{GuestVa, OwnedMemoryWait, PhysicalMemoryWait};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct EnrollmentHook {
            wait: OwnedMemoryWait,
            hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        }
        impl std::fmt::Debug for EnrollmentHook {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("EnrollmentHook")
                    .field("wait", &self.wait)
                    .finish_non_exhaustive()
            }
        }
        impl PhysicalMemoryWait for EnrollmentHook {
            fn is_ready(&self) -> bool {
                self.wait.0.is_ready()
            }
            fn enroll(
                &self,
                wake: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                let enrollment = self.wait.0.enroll(wake);
                if let Some(hook) = self.hook.lock().take() {
                    hook();
                }
                // Preserve the pre-hook sample: runtime must also handle release
                // between enrollment and its subsequent readiness check.
                enrollment
            }
        }
        let during_preparation = matches!(scenario, OwnerPhysicalScenario::KillDuringPreparation);
        let reserved_leader = matches!(
            scenario,
            OwnerPhysicalScenario::ReservedLeaderKillParked
                | OwnerPhysicalScenario::ReservedLeaderKillDuringEnrollment
        );
        let kill_pending = !matches!(
            scenario,
            OwnerPhysicalScenario::ReleaseParked | OwnerPhysicalScenario::ReleaseDuringEnrollment
        );
        let during_enrollment = matches!(
            scenario,
            OwnerPhysicalScenario::KillDuringEnrollment
                | OwnerPhysicalScenario::KillDuringPreparation
                | OwnerPhysicalScenario::NonLeaderKillDuringEnrollment
                | OwnerPhysicalScenario::ReservedLeaderKillDuringEnrollment
                | OwnerPhysicalScenario::ReleaseDuringEnrollment
        );
        let non_leader = reserved_leader
            || matches!(
                scenario,
                OwnerPhysicalScenario::NonLeaderKillParked
                    | OwnerPhysicalScenario::NonLeaderKillDuringEnrollment
            );
        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        crate::host_globals_tests::with_test_zone(carrick_el1_abi::zone_tables().unwrap(), || {
            let dispatcher = SyscallDispatcher::new();
            let (runtime, scheduler, kernel, root, process, generation) =
                test_carrier_graph_with_dispatcher!(72_759, dispatcher);
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::FILES,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(72_760))
                .unwrap()
                .commit()
                .unwrap()
                .start_thread()
                .unwrap()
                .into_context();
            let registration = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .unwrap();
            let (root, sibling, generation) = if non_leader {
                use executor::TaskBindingResolver;
                let directory = runtime.persistent_bindings();
                let authority = directory
                    .take_submission_authority(root.thread().key(), generation)
                    .unwrap();
                let state = executor::tests::task_state(&sibling, 759);
                let child_generation = sibling
                    .thread()
                    .publish_initial_task_state(state.clone())
                    .unwrap();
                let binding = executor::tests::hvpatch_test_binding(&sibling, &state, 759);
                let dormant = directory
                    .prepare_submission(
                        &scheduler,
                        executor::TaskSubmissionShape::SameTaskSibling {
                            grant: (root.thread().key(), generation),
                        },
                        Some(&authority),
                        Arc::clone(sibling.thread()),
                        child_generation,
                        Arc::clone(&binding),
                    )
                    .unwrap();
                executor::tests::activate_hvpatch_test_submission(
                    dormant,
                    &scheduler,
                    &sibling,
                    &state,
                    child_generation,
                    binding.as_ref(),
                );
                directory.restore_submission_authority(authority).unwrap();
                // Keep the live carrier-owned leader parked while the sibling
                // executes. Its signal mask still owns process-directed kill.
                let leader = scheduler
                    .try_take(&registration)
                    .unwrap()
                    .expect("leader runnable");
                assert_eq!(leader.thread().key(), root.thread().key());
                scheduler
                    .settle_blocked(
                        leader,
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    )
                    .unwrap();
                (sibling, root, child_generation)
            } else {
                (root, sibling, generation)
            };
            assert!(sibling.exact_thread_is_live());
            if non_leader {
                assert_ne!(root.thread().key().tid.raw(), root.task().key().id.raw());
                assert_eq!(
                    sibling.thread().key().tid.raw(),
                    sibling.task().key().id.raw()
                );
                assert!(!sibling.thread().control_slot().native_signal_owner());
                assert!(
                    !sibling
                        .thread()
                        .blocked_mask()
                        .contains(carrick_abi::LINUX_SIGKILL)
                );
            }
            let tid = root.thread().registry_id();
            let registry = Arc::new(ThreadRegistry::new(tid));
            let futex = Arc::new(FutexTable::new());
            let reporter = crate::compat::CompatReporter::default();
            let content = Arc::new(CodeContent::new(4096));
            let mut executing = content.observe(0, 4).unwrap();
            executing.begin_execution().unwrap();
            let reader = Arc::new(Mutex::new(Some(executing)));
            let physical = OwnedMemoryWait(Arc::new(
                PendingContentWrite::new(content.clone(), 0, 4096).unwrap(),
            ));
            assert_eq!(content.writer_count(), 1);
            assert_eq!(
                content.observe(0, 4).unwrap_err(),
                ContentError::WriteInProgress
            );
            let reserved_delivery = Arc::new(Mutex::new(None));
            let kill = {
                let leader = Arc::new(sibling.retain_exact());
                let reservation = reserved_delivery.clone();
                let context = Arc::new(root.retain_exact());
                move || {
                    let kill = carrick_kernel::kernel::LinuxSignal::for_signal_number(
                        carrick_abi::LINUX_SIGKILL,
                    )
                    .unwrap();
                    context.signal_authority().enqueue_task_standard(kill, None);
                    if non_leader {
                        assert_eq!(
                            carrick_kernel::kernel::continuation::owner_wait_cancellation(&context),
                            Some(carrick_kernel::kernel::continuation::OwnerWaitCancellation::Carrier),
                        );
                        assert!(
                            carrick_kernel::kernel::continuation::reserve_killable_wait_signal(
                                &context
                            )
                            .is_none(),
                            "the live unblocked leader owns process-signal delivery",
                        );
                    }
                    if reserved_leader {
                        *reservation.lock() = Some(
                            carrick_kernel::kernel::continuation::reserve_killable_wait_signal(
                                &leader,
                            )
                            .expect("leader must own the actual fatal reservation"),
                        );
                    }
                    context.task().wake();
                }
            };
            let enrollment_kill = kill.clone();
            let enrollment_reader = reader.clone();
            let mut refusal = Some(OwnedMemoryWait(Arc::new(EnrollmentHook {
                wait: physical,
                hook: Mutex::new(Some(Box::new(move || {
                    if during_enrollment {
                        if kill_pending && !during_preparation {
                            enrollment_kill();
                        }
                        let executing = enrollment_reader.lock().take();
                        drop(executing);
                    }
                }))),
            })));
            let retries = Arc::new(AtomicUsize::new(0));
            let prepare_retries = retries.clone();
            let prepare_content = content.clone();
            let writer_counts = Arc::new(Mutex::new(Vec::new()));
            let prepare_counts = writer_counts.clone();
            let prepare_kill = kill.clone();
            let mut engine = CrashCaptureTestEngine {
                copyout_prepare: Some(Box::new(move || {
                    if let Some(wait) = refusal.take() {
                        return Some(wait);
                    }
                    prepare_retries.fetch_add(1, Ordering::SeqCst);
                    prepare_counts.lock().push(prepare_content.writer_count());
                    if during_preparation {
                        prepare_kill();
                    }
                    None
                })),
                exec_support: true,
                snapshot_cpu: Some(executor::tests::task_state(&root, 759).cpu),
                ..Default::default()
            };
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) =
                engine.snapshot_cpu.as_mut().unwrap()
            else {
                unreachable!()
            };
            Arc::make_mut(cpu).syscall_continuation =
                Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                    sequence: 1,
                    state: 0,
                    trap_kind: 0,
                    response_action: 0,
                    flags: 0,
                    native_nr: 59,
                    args: [0x410000, 0, 0, 0, 0, 0],
                    x8: 59,
                    resume_pc: 0x400004,
                    spsr: 0,
                    fp: 0,
                    lr: 0,
                    sp: 0x420000,
                    esr: 0,
                    return_value: 0,
                    resume_x16: 0,
                    resume_x17: 0,
                });
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::syscall::nr::PIPE2,
                args: [GuestVa::new(0x410000).raw(), 0, 0, 0, 0, 0],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(59),
            };
            let request = SyscallRequest::from_raw(frame);
            let outcome = kernel
                .dispatcher
                .dispatch_threaded(
                    &root,
                    request,
                    &mut engine,
                    &reporter,
                    ThreadCtx::new(tid, &registry, &futex),
                )
                .unwrap();
            assert!(matches!(outcome, DispatchOutcome::OwnerPhysicalWait { .. }));
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                registry,
                futex,
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(root.thread().clone()),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                VcpuThreadRegistry::default(),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(root.retain_exact());
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(Arc::clone(root.thread())),
                        Arc::clone(&state.kicker),
                        tid,
                        test_execution_slot(),
                    )
                    .unwrap(),
            );
            state.zone_mm = Some(root.shared().mm().id().raw());
            state.syscall_completion =
                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                    PreparedSyscall {
                        request,
                        original_args: request.args,
                    },
                    root.retain_exact(),
                    None,
                ));
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let mut running = scheduler
                .try_take(&registration)
                .unwrap()
                .expect("waiter runnable");
            assert_eq!(running.generation(), generation);
            let binding_state = executor::tests::task_state(&root, 759);
            let binding = executor::tests::hvpatch_test_binding(&root, &binding_state, 759);
            let publish = |_, _| Ok(());
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &publish,
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
                exec_replacement: None,
            };
            let need_resched = AtomicBool::new(false);
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            control.binding = Some(&binding);
            let exit = job
                .route_outcome(&mut engine, &mut control, frame, outcome)
                .unwrap();
            if kill_pending || !during_enrollment {
                assert_eq!(
                    engine.prepared_commits, 0,
                    "fatal cancellation must precede output commit"
                );
            }
            if kill_pending || !during_enrollment {
                assert_eq!(root.resources().files().slot_count(), 0);
            }
            let (exit, mut settled) = if during_enrollment {
                (exit, running)
            } else {
                assert!(matches!(exit, executor::ExecutorExit::Blocked(_)));
                let lease = control.submission.take_execution_lease().unwrap();
                running.restore_lease(lease).unwrap();
                scheduler
                    .settle_blocked(
                        running,
                        carrick_kernel::kernel::objects::BlockedReason::HostWait,
                    )
                    .unwrap();
                assert_eq!(
                    scheduler.queued_len(),
                    0,
                    "physical dependency must remain blocked"
                );
                root.task().wake();
                assert_eq!(
                    scheduler.queued_len(),
                    0,
                    "nonfatal notifications cannot release the wait"
                );
                if kill_pending {
                    kill();
                }
                if !kill_pending || non_leader {
                    let executing = reader.lock().take();
                    drop(executing);
                }
                let mut resumed = scheduler
                    .try_take(&registration)
                    .unwrap()
                    .expect("release or SIGKILL must make the task runnable");
                control.submission.authority =
                    executor::ExecutionLeaseAuthoritySlot::from(Some(resumed.take_lease()));
                let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
                (exit, resumed)
            };
            assert_eq!(
                content.writer_count(),
                0,
                "resume must release retained writer custody"
            );
            assert!(content.observe(0, 4).is_ok());
            assert_eq!(
                root.resources().files().slot_count(),
                if kill_pending { 0 } else { 2 }
            );

            if !kill_pending {
                assert!(
                    matches!(exit, executor::ExecutorExit::Syscall),
                    "copyout must complete: {exit:?}"
                );
                assert_eq!(
                    *writer_counts.lock(),
                    vec![0],
                    "writer exclusion held across retry"
                );
                assert_eq!(retries.load(Ordering::SeqCst), 1);
                assert_eq!(engine.prepared_commits, 1);
                assert_eq!(engine.guest_memory[&0x410000].len(), 8);
                assert_eq!(engine.completed_syscalls.len(), 1);
                let lease = control.submission.take_execution_lease().unwrap();
                settled.restore_lease(lease).unwrap();
                scheduler.settle_exited(settled).unwrap();
                scheduler.unregister_executor(&registration).unwrap();
                scheduler.close();
                return;
            }
            assert!(
                matches!(exit, executor::ExecutorExit::Yielded),
                "terminal drain handoff: {exit:?}"
            );
            assert!(job.phase.is_terminal_transition());
            let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
            assert!(
                matches!(exit, executor::ExecutorExit::Exited),
                "SIGKILL must terminate: {exit:?}"
            );
            assert_eq!(
                retries.load(Ordering::SeqCst),
                usize::from(during_preparation),
                "only the preparation that publishes cancellation may run"
            );
            assert_eq!(engine.prepared_commits, 0);
            assert!(!engine.guest_memory.contains_key(&0x410000));
            let Some(Ok(VcpuLoopOutcome::ProcessExit(run))) = &job.terminal_result else {
                panic!("SIGKILL did not publish process termination");
            };
            assert_eq!(run.terminating_signal, Some(carrick_abi::LINUX_SIGKILL));
            assert!(!root.kernel().task_key_is_live(root.task().key()));
            let lease = control.submission.take_execution_lease().unwrap();
            settled.restore_lease(lease).unwrap();
            scheduler.settle_exited(settled).unwrap();
            let executing = reader.lock().take();
            drop(executing);
            assert_eq!(
                scheduler.queued_len(),
                0,
                "late physical notification resurrected a dead task"
            );
            scheduler.unregister_executor(&registration).unwrap();
            scheduler.close();
        });
    }

    #[test]
    fn serial_host_owner_fork_wait_parks_until_selection_release_and_redispatches() {
        use carrick_el1_linux::mm_portal::{
            MmPortal,
            test_support::{ROOT, Region, admit_notified, nodes},
        };
        use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};

        let dispatcher = SyscallDispatcher::new();
        let (runtime, scheduler, kernel, root, process, generation) =
            test_carrier_graph_with_dispatcher!(72_843, dispatcher);
        use crate::vcpu_loop::executor::binding::TaskBindingResolver;
        let root_authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), generation)
            .unwrap();
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let region = Box::leak(Box::new(Region::new()));
        let zone = region.zone();
        let mm = admit_notified(region, root.shared().mm().id().raw(), ROOT, 1, 0);
        let carrier = NonZeroU64::MIN;
        assert!(region.portal_slots().bind_carrier(carrier));
        let view = nodes(region);
        let portal = MmPortal::new(carrier, region.table(), &zone.spaces, &view)
            .with_zone(zone)
            .unwrap();
        let handle = portal.admitted_handle(mm, 0).unwrap();
        assert!(zone.spaces.bind_selection(mm.raw()));
        let wait = portal
            .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Selection)
            .unwrap()
            .unwrap();

        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.ptr.as_ptr());
        crate::host_globals_tests::with_test_zone(zone, || {
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(435),
                native_number: carrick_abi::NativeNr(435),
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                args: [0x410000, 88, 0, 0, 0, 0],
            };
            let tid = root.thread().registry_id();
            let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(tid)),
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(root.thread().clone()),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                VcpuThreadRegistry::default(),
                kicker.clone(),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(root.thread().clone()),
                        kicker,
                        tid,
                        test_execution_slot(),
                    )
                    .unwrap(),
            );
            state.zone_mm = Some(mm.raw());
            state.service_kernel_context = Some(root.retain_exact());
            let task = executor::tests::task_state(&root, 843);
            let binding = executor::tests::hvpatch_test_binding(&root, &task, 843);
            let mut snapshot = task.cpu;
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut snapshot else {
                unreachable!()
            };
            let cpu = Arc::make_mut(cpu);
            cpu.asid_generation = process.asid_generation();
            cpu.syscall_continuation = Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                sequence: 1,
                state: 1,
                trap_kind: 1,
                response_action: 0,
                flags: 0,
                native_nr: 435,
                args: frame.args,
                x8: 435,
                resume_pc: 0x4004,
                spsr: 0,
                fp: 0,
                lr: 0,
                sp: 0x430000,
                esr: 0x15 << 26,
                return_value: 0,
                resume_x16: 0,
                resume_x17: 0,
            });
            let reads = Arc::new(Mutex::new(Vec::new()));
            let mut engine = CrashCaptureTestEngine {
                next_syscall: Some(frame),
                exec_support: true,
                in_process_fork: true,
                owner_fork_wait_once: Some(wait),
                read_tracker: Some(reads.clone()),
                snapshot_cpu: Some(snapshot),
                ..Default::default()
            };
            let pidfd_out = 0x411000_u64;
            let mut clone_args = vec![0_u8; 88];
            let clone_flags = carrick_abi::LinuxCloneFlags::PIDFD.bits();
            clone_args[0..8].copy_from_slice(&clone_flags.to_le_bytes());
            clone_args[8..16].copy_from_slice(&pidfd_out.to_le_bytes());
            clone_args[32..40].copy_from_slice(&(carrick_abi::LINUX_SIGCHLD as u64).to_le_bytes());
            engine.guest_memory.insert(frame.args[0], clone_args);
            engine.guest_memory.insert(pidfd_out, vec![0_u8; 4]);

            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let mut running = scheduler.try_take(&registration).unwrap().unwrap();
            assert_eq!(running.generation(), generation);
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let (continuation, initial_reads) = {
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: Some(&root_authority),
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                control.binding = Some(&binding);

                let parked = job
                    .poll_with_engine_typed(&mut engine, &mut control)
                    .unwrap();
                let initial_reads = reads.lock().clone();
                assert!(!initial_reads.is_empty());
                assert_eq!(
                    root.resources().files().slot_count(),
                    0,
                    "OwnerForkWait must roll back reserved pidfd"
                );
                let executor::ExecutorExit::BlockedContinuation {
                    continuation,
                    vfork_activation: None,
                } = parked
                else {
                    panic!("owner fork must yield a continuation: {parked:?}");
                };
                assert!(
                    job.state.guest_execution.is_none(),
                    "fork releases its executor participation"
                );
                assert!(
                    engine.completed_syscalls.is_empty(),
                    "fork still owes a return"
                );
                running
                    .restore_lease(control.submission.take_execution_lease().unwrap())
                    .unwrap();
                (continuation, initial_reads)
            };
            let record = continuation.zone_wait().unwrap().record;
            runtime
                .persistent_bindings()
                .restore_submission_authority(root_authority)
                .ok()
                .unwrap();
            let wait_service = carrick_kernel::kernel::continuation::CarrierWaitService::new(
                Arc::clone(&scheduler),
            );
            let mut enrollment = wait_service.prepare_registration(&continuation);
            wait_service.enroll(&mut enrollment).unwrap();
            scheduler
                .settle_blocked_continuation(running, *continuation, enrollment)
                .unwrap();
            assert!(scheduler.try_take(&registration).unwrap().is_none());
            assert_eq!(*reads.lock(), initial_reads);

            let wake_scheduler = Arc::clone(&scheduler);
            carrick_kernel::el1_zone::with_test_handback_publisher(
                Arc::new(move |event| {
                    if let carrick_kernel::el1_zone::HandbackEvent::Ready(record) = event {
                        wake_scheduler.publish_zone_handback(record);
                    }
                }),
                || {
                    zone.release_bound_selection(
                        NonZeroU64::new(mm.raw()).unwrap(),
                        SpaceReleaseVenue {
                            zone,
                            waker: carrick_sched_core::Waker::Host,
                            deliver: SpaceWakeDelivery::Captured(&|_, _, owned| {
                                let _ = owned.defer_handbacks();
                            }),
                        },
                    )
                    .unwrap();
                    carrick_kernel::el1_zone::hand_back_completions();
                },
            );
            let mut resumed = scheduler
                .try_take(&registration)
                .unwrap()
                .expect("selection release must wake fork");
            let resumed_authority = runtime
                .persistent_bindings()
                .take_submission_authority(root.thread().key(), resumed.generation())
                .unwrap();
            let mut resume_submission = executor::ExecutorSubmissionContext {
                registration: Some(&registration),
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: Some(&resumed_authority),
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(resumed.take_lease())),
                exec_replacement: None,
            };
            let mut resume_control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut resume_submission);
            resume_control.binding = Some(&binding);
            let completed = job
                .poll_with_engine_typed(&mut engine, &mut resume_control)
                .unwrap();
            assert!(
                matches!(completed, executor::ExecutorExit::Syscall),
                "retried owner fork must complete syscall: {completed:?}"
            );
            assert_eq!(*reads.lock(), initial_reads.repeat(2));
            assert!(zone.live(record).is_none());
            assert_eq!(
                root.resources().files().slot_count(),
                1,
                "retried owner fork must commit its pidfd"
            );
            assert_eq!(engine.completed_syscalls.len(), 1);
            let child_pid = engine.completed_syscalls[0];
            assert!(
                child_pid > 1,
                "retried owner fork must publish real child pid: {child_pid}"
            );
            resumed
                .restore_lease(resume_control.submission.take_execution_lease().unwrap())
                .unwrap();
            scheduler.settle_exited(resumed).unwrap();
            scheduler.unregister_executor(&registration).unwrap();
            scheduler.close();
        });
    }

    #[test]
    fn serial_host_futex_deadline_survives_zone_word_recheck_owner_park() {
        futex_zone_owner_wait(false);
    }

    #[test]
    fn serial_host_futex_owner_cancellation_releases_deadline_before_owner_readiness() {
        futex_zone_owner_wait(true);
    }

    fn futex_zone_owner_wait(cancelled: bool) {
        use carrick_aarch64::code_content::{CodeContent, PendingContentWrite};
        use carrick_guest_mem::{MemoryError, OwnedMemoryWait};
        use carrick_kernel::kernel::container::ClockDomain;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        let zone = carrick_el1_abi::zone_tables().unwrap();
        crate::host_globals_tests::with_test_zone(zone, || {
            let clock = Arc::new(ClockDomain::deterministic(
                std::time::SystemTime::UNIX_EPOCH,
            ));
            let dispatcher = SyscallDispatcher::new();
            let (runtime, scheduler, kernel, root, process, generation) =
                test_carrier_graph_with_dispatcher!(72_845, dispatcher, Some(clock.clone()));
            root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::THREAD
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::FILES,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(72_846))
                .unwrap()
                .commit()
                .unwrap()
                .start_thread()
                .unwrap()
                .into_context();
            assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
            let registration = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .unwrap();
            let tid = root.thread().registry_id();
            let registry = Arc::new(ThreadRegistry::new(tid));
            let futex = Arc::new(FutexTable::new());
            let content = Arc::new(CodeContent::new(4096));
            let mut reader = content.observe(0, 4).unwrap();
            reader.begin_execution().unwrap();
            let physical = OwnedMemoryWait(Arc::new(
                PendingContentWrite::new(content.clone(), 0, 4096).unwrap(),
            ));
            let physical = Mutex::new(Some(physical));
            let loads = Arc::new(AtomicUsize::new(0));
            let observed_loads = loads.clone();
            let mut engine = CrashCaptureTestEngine {
                atomic_word: Some(Box::new(move |address| {
                    assert_eq!(address, 0x410000);
                    let load = observed_loads.fetch_add(1, Ordering::SeqCst) + 1;
                    if load == 2 {
                        Err(MemoryError::Physical(physical.lock().take().unwrap()))
                    } else {
                        Ok(7)
                    }
                })),
                exec_support: true,
                snapshot_cpu: Some(executor::tests::task_state(&root, 845).cpu),
                ..Default::default()
            };
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(98),
                native_number: carrick_abi::NativeNr(98),
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                args: [0x410000, 128, 7, 0x420000, 0, 0],
            };
            let request = SyscallRequest::from_raw(frame);
            engine.guest_memory.insert(
                0x420000,
                [5_i64.to_ne_bytes(), 0_i64.to_ne_bytes()].concat(),
            );
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) =
                engine.snapshot_cpu.as_mut().unwrap()
            else {
                unreachable!()
            };
            Arc::make_mut(cpu).syscall_continuation =
                Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                    sequence: 1,
                    state: 0,
                    trap_kind: 0,
                    response_action: 0,
                    flags: 0,
                    native_nr: 98,
                    args: frame.args,
                    x8: 98,
                    resume_pc: 0x400004,
                    spsr: 0,
                    fp: 0,
                    lr: 0,
                    sp: 0x430000,
                    esr: 0,
                    return_value: 0,
                    resume_x16: 0,
                    resume_x17: 0,
                });
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                registry,
                futex,
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(root.thread().clone()),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                VcpuThreadRegistry::default(),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(root.retain_exact());
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(root.thread().clone()),
                        state.kicker.clone(),
                        tid,
                        test_execution_slot(),
                    )
                    .unwrap(),
            );
            state.zone_mm = Some(root.shared().mm().id().raw());
            state.syscall_completion =
                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                    PreparedSyscall {
                        request,
                        original_args: request.args,
                    },
                    root.retain_exact(),
                    None,
                ));
            let token = state.syscall_completion.guest("test token").unwrap();
            let outcome = kernel
                .dispatcher
                .dispatch_threaded(
                    &root,
                    request,
                    &mut engine,
                    &kernel.reporter,
                    ThreadCtx::new(tid, &state.registry, &state.futex)
                        .with_relative_futex_wait(token.relative_futex_wait()),
                )
                .unwrap();
            assert!(
                matches!(outcome, DispatchOutcome::ZoneFutexWait { timeout: Some(t), .. } if t == Duration::from_secs(5))
            );
            assert_eq!(loads.load(Ordering::SeqCst), 1);
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            let mut running = scheduler.try_take(&registration).unwrap().unwrap();
            assert_eq!(running.generation(), generation);
            let binding_state = executor::tests::task_state(&root, 845);
            let binding = executor::tests::hvpatch_test_binding(&root, &binding_state, 845);
            let publish = |_, _| Ok(());
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &publish,
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
                exec_replacement: None,
            };
            let need_resched = AtomicBool::new(false);
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            control.binding = Some(&binding);
            let exit = job
                .route_outcome(&mut engine, &mut control, frame, outcome)
                .unwrap();
            assert!(matches!(exit, executor::ExecutorExit::Blocked(_)));
            assert_eq!(loads.load(Ordering::SeqCst), 2);
            running
                .restore_lease(control.submission.take_execution_lease().unwrap())
                .unwrap();
            scheduler
                .settle_blocked(
                    running,
                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                )
                .unwrap();
            clock.advance(Duration::from_secs(1)).unwrap();
            if cancelled {
                sibling.signal_authority().enqueue_task_standard(
                    carrick_kernel::kernel::LinuxSignal::for_signal_number(
                        carrick_abi::LINUX_SIGKILL,
                    )
                    .unwrap(),
                    None,
                );
                root.task().wake();
                let mut resumed = scheduler
                    .try_take(&registration)
                    .unwrap()
                    .expect("fatal signal wakes the owner-blocked futex");
                control.submission.authority =
                    executor::ExecutionLeaseAuthoritySlot::from(Some(resumed.take_lease()));
                let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
                assert!(
                    matches!(exit, executor::ExecutorExit::Yielded),
                    "terminal handoff: {exit:?}"
                );
                assert!(job.phase.is_terminal_transition());
                assert!(
                    job.state.syscall_completion.is_idle(),
                    "cancellation consumes the futex deadline"
                );
                let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
                assert!(
                    matches!(exit, executor::ExecutorExit::Exited),
                    "terminal completion: {exit:?}"
                );
                assert_eq!(
                    loads.load(Ordering::SeqCst),
                    2,
                    "cancellation must precede any operand retry"
                );
                assert!(
                    engine.completed_syscalls.is_empty(),
                    "a cancelled wait must never return to the guest"
                );
                resumed
                    .restore_lease(control.submission.take_execution_lease().unwrap())
                    .unwrap();
                scheduler.settle_exited(resumed).unwrap();
                drop(reader);
                assert_eq!(content.writer_count(), 0);
                assert_eq!(
                    scheduler.queued_len(),
                    0,
                    "late owner release cannot revive the cancelled wait"
                );
                scheduler.unregister_executor(&registration).unwrap();
                scheduler.close();
                return;
            }
            drop(reader);
            let mut resumed = scheduler
                .try_take(&registration)
                .unwrap()
                .expect("owner release wakes waiter");
            control.submission.authority =
                executor::ExecutionLeaseAuthoritySlot::from(Some(resumed.take_lease()));
            let before = Instant::now();
            let exit = job.poll_with_engine(&mut engine, &mut control).unwrap();
            let after = Instant::now();
            let executor::ExecutorExit::BlockedContinuation { continuation, .. } = exit else {
                panic!("expected timed zone park, got {exit:?}")
            };
            let deadline = continuation.deadline().unwrap();
            assert!(deadline >= before + Duration::from_secs(4));
            assert!(deadline <= after + Duration::from_secs(4));
            assert_eq!(loads.load(Ordering::SeqCst), 4);
            assert!(
                job.state.syscall_completion.is_idle(),
                "deadline transferred to zone wait"
            );
            assert_eq!(content.writer_count(), 0);
            drop(continuation);
            resumed
                .restore_lease(control.submission.take_execution_lease().unwrap())
                .unwrap();
            scheduler.settle_exited(resumed).unwrap();
            scheduler.unregister_executor(&registration).unwrap();
            scheduler.close();
            drop(runtime);
        });
    }

    #[test]
    fn physical_owner_wait_sigkill_enters_production_terminal_without_readiness() {
        exercise_physical_owner_wait(false, false);
    }

    #[test]
    fn serial_host_native_sibling_kill_cancels_physical_owner_wait_without_readiness() {
        exercise_physical_owner_wait(true, false);
    }

    #[test]
    fn serial_host_native_sibling_tgkill_cancels_physical_owner_wait_without_readiness() {
        exercise_physical_owner_wait(true, true);
    }

    fn exercise_physical_owner_wait(native: bool, thread_directed: bool) {
        #[derive(Debug)]
        struct NotReady;
        impl carrick_guest_mem::PhysicalMemoryWait for NotReady {
            fn is_ready(&self) -> bool {
                false
            }
            fn enroll(
                &self,
                _: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                (Box::new(()), false)
            }
        }
        let dispatcher = SyscallDispatcher::new();
        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_431, dispatcher);
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let mut _published = None;
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
        let native_owner = if native {
            use carrick_el1_linux::mm_portal::test_support::{ROOT, Region, admit_notified};
            let region = Box::leak(Box::new(Region::new()));
            let zone = region.zone();
            _published = Some(host_globals.publish_el1_region(region.ptr.as_ptr()));
            admit_notified(region, root.shared().mm().id().raw(), ROOT, 1, 0);
            let mut owner = tests::native_owner_fixture(&root, zone);
            let sibling = root
                .kernel()
                .reserve_thread_clone(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::THREAD,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(72_432))
                .unwrap()
                .commit_for_el1()
                .unwrap()
                .into_context()
                .unwrap();
            tests::native_owner_add_sibling(&mut owner, &sibling);
            Some(Arc::new(owner))
        } else {
            None
        };
        let tid = ThreadId::synthetic_for_tests(72_431);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            kicker,
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(root.thread())),
                    Arc::clone(&state.kicker),
                    tid,
                    test_execution_slot(),
                )
                .unwrap(),
        );
        let mut engine = CrashCaptureTestEngine {
            native_owner: native_owner.clone(),
            prepare_dependency: Some(carrick_guest_mem::OwnedMemoryWait(Arc::new(NotReady))),
            ..Default::default()
        };
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::syscall::nr::PIPE2,
            args: [0x2000, 0, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::PIPE2.raw()),
        };
        let outcome = state
            .service_threaded_syscall(&kernel, &mut engine, frame, None)
            .unwrap();
        assert!(matches!(outcome, DispatchOutcome::OwnerPhysicalWait { .. }));
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let reject_descendant = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: Some(&registration),
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        assert!(matches!(
            job.route_outcome(&mut engine, &mut control, frame, outcome)
                .unwrap(),
            executor::ExecutorExit::Blocked(_)
        ));
        let lease = submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler
            .settle_blocked(
                running,
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            )
            .unwrap();
        assert_eq!(scheduler.queued_len(), 0);
        // A generic wake, including a bridge stop, cannot make an unready
        // killable owner wait runnable. SIGKILL below uses the real publisher.
        root.task().wake();
        assert_eq!(scheduler.queued_len(), 0);
        if native {
            let bridge = root.kernel().host_signal();
            struct ClearStop<'a>(&'a dyn carrick_hal::HostSignalBridge, i32);
            impl Drop for ClearStop<'_> {
                fn drop(&mut self) {
                    self.0.take_pending_in_for(
                        self.1,
                        carrick_abi::SigSet::EMPTY.with(carrick_abi::LINUX_SIGSTOP),
                    );
                }
            }
            let clear_stop = ClearStop(bridge.as_ref(), root.thread().key().tid.raw());
            bridge.publish_pending_for(root.thread().key().tid.raw(), carrick_abi::LINUX_SIGSTOP);
            root.task().wake();
            assert_eq!(
                scheduler.queued_len(),
                0,
                "SIGSTOP must not wake a physical owner wait"
            );
            drop(clear_stop);
        }
        if let Some(owner) = &native_owner {
            let doorbell = if thread_directed {
                owner.tgkill_from_sibling()
            } else {
                owner.kill_from_sibling()
            };
            assert!(
                doorbell.is_some(),
                "native SIGKILL must publish an event-driven host wake"
            );
            carrick_kernel::el1_delegation::settle_host_work_boundary(
                root.kernel(),
                false,
                doorbell,
            );
        } else {
            root.signal_authority().enqueue_thread_standard(
                carrick_kernel::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGKILL)
                    .unwrap(),
                None,
            );
            root.task().wake();
        }
        assert_eq!(
            scheduler.queued_len(),
            1,
            "signal publication must wake the parked physical wait"
        );
        let mut running = scheduler
            .try_take(&registration)
            .unwrap()
            .expect("fatal signal must reach physical waiter executor");
        submission.authority =
            executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease()));
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        assert!(
            !kernel.process_exiting(),
            "posting SIGKILL alone is not group exit"
        );
        if native {
            // A host-bridge signal still pending at the cancel: the shared
            // `transfer_native_fatal` must hand it to native ingress before
            // the engine cancel, so native custody owns it (#3918).
            assert!(
                carrick_el1_abi::signal_ingress_host()
                    .expect("native owner publishes the EL1 region")
                    .take()
                    .is_none(),
                "the ingress queue starts empty"
            );
            kernel
                .dispatcher
                .host_signal
                .publish_process_signal(carrick_abi::LINUX_SIGUSR1);
        }
        job.poll_with_engine(&mut engine, &mut control).unwrap();
        if native {
            let event = carrick_el1_abi::signal_ingress_host()
                .unwrap()
                .take()
                .expect("a NativeFatal owner cancel must publish pending host ingress");
            assert_eq!(event.signal().number(), carrick_abi::LINUX_SIGUSR1);
            assert_eq!(event.scope(), carrick_el1_abi::ExternalSignalScope::Process);
            assert_eq!(engine.native_owner_cancellations, 1);
            assert!(
                carrick_el1_abi::Lifecycle::process_exit_custody(&*root.lifecycle_page())
                    .caller_reserved()
            );
        } else {
            assert!(
                job.phase.is_terminal_transition(),
                "SIGKILL must enter production termination while physical backing is unready"
            );
            assert!(kernel.process_exiting());
        }
        assert!(
            engine.completed_syscalls.is_empty(),
            "SIGKILL must not fabricate a syscall return"
        );
        assert_eq!(root.resources().files().slot_count(), 0);
        let lease = submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler.settle_runnable_successor(running).unwrap();
        scheduler.close();
    }

    /// #1733 (b), through the terminal owner: the process-terminal owner's
    /// core capture meets another holder's dependency (a retained reader of
    /// one page). The owner keeps the capture, releases its executor, enrols
    /// on the holder's existing release notification and blocks; the
    /// holder's single release wakes it, and the rerun captures a complete
    /// core before the terminal continues. Nothing polls.
    #[test]
    fn terminal_core_capture_parks_on_another_holder_then_publishes() {
        use super::super::crash::tests::ReleasableReader;

        let dispatcher = SyscallDispatcher::new();
        let mut auxv_bytes = Vec::new();
        auxv_bytes.extend_from_slice(&6_u64.to_le_bytes()); // AT_PAGESZ
        auxv_bytes.extend_from_slice(&4096_u64.to_le_bytes());
        auxv_bytes.extend_from_slice(&0_u64.to_le_bytes()); // AT_NULL
        auxv_bytes.extend_from_slice(&0_u64.to_le_bytes());
        dispatcher.set_auxv_image(auxv_bytes);
        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_733, dispatcher);
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
        let page = 4096_usize;
        let prefix = 0x0000_1000_0000_0000_u64;
        let target = prefix + 0x2000;
        let deferred = kernel
            .dispatcher
            .deferred_anonymous_state(root.shared().mm().id())
            .expect("deferred anonymous state");
        for address in [prefix, target] {
            deferred
                .reserve_fresh(carrick_guest_mem::GuestVa::new(address), page)
                .unwrap();
            deferred
                .begin_materialization(carrick_guest_mem::GuestVa::new(address), page)
                .unwrap()
                .commit();
            kernel.dispatcher.record_dynamic_mapping(
                address,
                page as u64,
                carrick_abi::LinuxProtFlags::READ | carrick_abi::LinuxProtFlags::WRITE,
                carrick_vfs::ProcMapSharing::Private,
                String::new(),
            );
        }

        let tid = ThreadId::synthetic_for_tests(72_733);
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        assert!(kernel.fatal_signal.record(FatalSignalRecord {
            image_generation: kernel.fatal_signal.current_generation(),
            tid: root.thread().key().tid,
            signo: 11,
            code: 1,
            addr: target,
        }));
        let reader = Arc::new(ReleasableReader::default());
        let reads = Arc::new(Mutex::new(Vec::new()));
        let mut engine = CrashCaptureTestEngine {
            guest_memory: [(prefix, vec![0xa5; page]), (target, vec![0x5a; page])].into(),
            core_owner: Some(root.shared().mm().id().raw()),
            backing_physical: Some((target, carrick_guest_mem::OwnedMemoryWait(reader.clone()))),
            backing_reads: Some(Arc::clone(&reads)),
            ..Default::default()
        };
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let reject_descendant = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: Some(&registration),
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);

        // The production terminal entry: claim, arm, capture.
        let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
            &kernel,
            128 + 11,
            Some(11),
            0,
            false,
        )));
        let exit = job.begin_persistent_process_terminal(
            &mut engine,
            PersistentTerminal::from_outcome(outcome),
            root.retain_exact(),
        );
        assert!(matches!(exit, executor::ExecutorExit::Yielded), "{exit:?}");
        assert!(matches!(
            &job.phase,
            HvpatchProductionPhase::EnrollRetainedMemory { action, .. }
                if matches!(action.as_ref(), RetainedMemoryAction::CoreCapture { .. })
        ));
        assert!(job.phase.is_terminal_transition());
        assert_eq!(reads.lock().as_slice(), &[(prefix, page)]);

        // Enrol on the holder's release and block without polling.
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let parked = job
            .poll_with_engine_typed(&mut engine, &mut control)
            .unwrap();
        assert!(
            matches!(
                parked,
                executor::ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::HostWait
                )
            ),
            "{parked:?}"
        );
        assert!(matches!(
            job.phase,
            HvpatchProductionPhase::ResumeRetainedPhysical { .. }
        ));
        let lease = submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler
            .settle_blocked(
                running,
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            )
            .unwrap();
        assert_eq!(scheduler.queued_len(), 0, "the holder still owns the wait");
        assert_eq!(reads.lock().len(), 1, "no read while parked");

        // A sibling changed memory while capture waited.
        engine.guest_memory.insert(prefix, vec![0xc3; page]);
        reader.release();
        assert_eq!(scheduler.queued_len(), 1, "one release, one wake");
        let mut running = scheduler
            .try_take(&registration)
            .unwrap()
            .expect("the release wakes the terminal owner");
        submission.authority =
            executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease()));
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let _ = job
            .poll_with_engine_typed(&mut engine, &mut control)
            .unwrap();
        assert_eq!(
            reads.lock().as_slice(),
            &[(prefix, page), (prefix, page), (target, page)],
            "the rerun captures a fresh snapshot"
        );
        let terminal = match &job.phase {
            HvpatchProductionPhase::TerminalProcessDrain { terminal, .. } => terminal,
            HvpatchProductionPhase::RetainedMemoryRetry { action } => match action.as_ref() {
                RetainedMemoryAction::ProcessFinish { terminal, .. } => terminal,
                _ => panic!("terminal continues as the process owner"),
            },
            _ => panic!("terminal continues after the core capture"),
        };
        let PersistentTerminal::Outcome {
            prepared_core: Some(prepared),
            ..
        } = terminal
        else {
            panic!("the rerun prepares a core publication");
        };
        assert_eq!(prepared.payload.extents.len(), 2);
        assert_eq!(prepared.payload.extents[0].bytes, vec![0xc3; page]);
        assert_eq!(prepared.payload.extents[1].bytes, vec![0x5a; page]);

        let lease = submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler.settle_runnable_successor(running).unwrap();
        scheduler.close();
    }

    /// #2020: the terminal owner retires the task from the live graph
    /// before it records the ProcessExit lifecycle event, so building the
    /// event from a live-graph lookup always failed ("hvpatch lifecycle
    /// record disappeared") and the event was lost. Drive the production
    /// terminal entry to completion and require the event, with the exact
    /// identity the task had while it was live.
    #[test]
    fn process_exit_lifecycle_event_survives_task_retirement() {
        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_741, SyscallDispatcher::new());
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
        let live = root
            .kernel()
            .task_identity(root.task().key().id)
            .expect("the exiting task is live before its terminal");
        let tid = ThreadId::synthetic_for_tests(72_741);
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let mut engine = CrashCaptureTestEngine::default();
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let reject_descendant = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: Some(&registration),
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);

        let outcome =
            VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(&kernel, 7, None, 0, false)));
        let mut exit = job.begin_persistent_process_terminal(
            &mut engine,
            PersistentTerminal::from_outcome(outcome),
            root.retain_exact(),
        );
        for _ in 0..8 {
            if !matches!(exit, executor::ExecutorExit::Yielded) {
                break;
            }
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            exit = job
                .poll_with_engine_typed(&mut engine, &mut control)
                .unwrap();
        }
        assert!(
            matches!(exit, executor::ExecutorExit::Exited),
            "the process terminal completes: {exit:?}"
        );
        assert!(!root.kernel().task_key_is_live(root.task().key()));
        let retirement = job
            .pending_terminal_retirement
            .as_ref()
            .expect("the terminal owner begins its address-space retirement");
        let event = retirement
            .lifecycle_event()
            .expect("the ProcessExit lifecycle event is recorded");
        assert_eq!(
            event.phase(),
            carrick_observability::probes::HvpatchGuestLifecyclePhase::ProcessExit
        );
        assert_eq!(event.pid(), live.task.id.raw());
        assert_eq!(
            event.ppid(),
            live.parent.map_or(0, |parent| parent.id.raw())
        );
        assert_eq!(event.task_serial(), live.task.serial.raw());
        assert_eq!(event.mm(), live.mm.raw());
        assert_eq!(event.detail(), 7);

        let lease = submission.take_execution_lease().unwrap();
        running.restore_lease(lease).unwrap();
        scheduler.settle_exited(running).unwrap();
        scheduler.close();
    }

    /// #4031: the HVPatch terminal derives the wait status's `WCOREDUMP`
    /// (`0x80`) bit strictly from `CorePublication::receipt()` via
    /// `RunResult::wait_status_encoding(CoreReceipt)`. Drive the production
    /// terminal entry for a SIGSEGV child twice:
    /// - once with a writable cwd (`/`) where `publish_core_atomic` mints a
    ///   `CorePublication`, asserting `WCOREDUMP` is set (`11 | 0x80`);
    /// - once with a missing cwd (`/missing-core-dir`) where core capture
    ///   still produces `prepared_core = Some(..)` but `publish_core_atomic`
    ///   fails (`CoreReceipt::UNPUBLISHED`), asserting `WCOREDUMP` is clear
    ///   (`11`).
    #[test]
    fn terminal_wait_status_takes_core_bit_from_core_publication_receipt() {
        use executor::binding::TaskBindingResolver as _;

        let run_child_sigsegv = |root_pid: i32, child_pid: i32, cwd: &str| -> i32 {
            let (root_runtime, scheduler, _root_kernel, root, root_process, root_gen) =
                test_carrier_graph_with_dispatcher!(root_pid, SyscallDispatcher::new());
            let child_mm = root_process.mm_resources().prepare_child().unwrap();
            let child_context = root_process
                .kernel_graph()
                .reserve_fork(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::empty(),
                    )
                    .unwrap(),
                    "core-receipt-child".to_owned(),
                    None,
                )
                .unwrap()
                .prepare_with_mm_backend(
                    child_mm.backend(),
                    ThreadId::synthetic_for_tests(child_pid),
                )
                .unwrap()
                .commit()
                .unwrap()
                .into_parts()
                .unwrap()
                .0;
            let child_backend = root_process
                .mm_resources()
                .publish_child(child_context.task().key(), child_mm)
                .unwrap();
            let child_process = root_process.published_child_context(&child_context, child_backend);

            let child_dispatcher = SyscallDispatcher::new();
            let mut auxv_bytes = Vec::new();
            auxv_bytes.extend_from_slice(&6_u64.to_le_bytes()); // AT_PAGESZ
            auxv_bytes.extend_from_slice(&4096_u64.to_le_bytes());
            auxv_bytes.extend_from_slice(&0_u64.to_le_bytes()); // AT_NULL
            auxv_bytes.extend_from_slice(&0_u64.to_le_bytes());
            child_dispatcher.set_auxv_image(auxv_bytes);
            child_dispatcher.set_cwd(cwd);
            child_dispatcher.bind_hvpatch_process(Arc::new(child_process.clone()));

            let child_kernel = Arc::new(KernelState::new(
                child_dispatcher,
                Arc::new(EndpointTestSignalPump),
                Arc::new(EndpointTestSignalArrival),
                Some(child_process.clone()),
                Some(Arc::clone(&root_runtime)),
            ));
            let directory = root_runtime.persistent_bindings();
            let authority = directory
                .take_submission_authority(root.thread().key(), root_gen)
                .unwrap();

            let mut child_state = executor::tests::task_state(&child_context, 500);
            child_state.asid_generation = child_process.asid_generation();
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut child_state.cpu else {
                unreachable!()
            };
            Arc::make_mut(cpu).asid_generation = child_process.asid_generation();
            let child_generation = child_context
                .thread()
                .publish_initial_task_state(child_state.clone())
                .unwrap();
            let child_binding =
                executor::tests::hvpatch_test_binding(&child_context, &child_state, 600);
            let dormant = directory
                .prepare_submission(
                    &scheduler,
                    executor::TaskSubmissionShape::Descendant {
                        grant: (root.thread().key(), root_gen),
                    },
                    Some(&authority),
                    Arc::clone(child_context.thread()),
                    child_generation,
                    Arc::clone(&child_binding),
                )
                .unwrap();
            executor::tests::activate_hvpatch_test_submission(
                dormant,
                &scheduler,
                &child_context,
                &child_state,
                child_generation,
                child_binding.as_ref(),
            );

            child_context
                .thread()
                .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
            let page = 4096_usize;
            let addr = 0x0000_1000_0000_0000_u64;
            let deferred = child_kernel
                .dispatcher
                .deferred_anonymous_state(child_context.shared().mm().id())
                .expect("deferred anonymous state");
            deferred
                .reserve_fresh(carrick_guest_mem::GuestVa::new(addr), page)
                .unwrap();
            deferred
                .begin_materialization(carrick_guest_mem::GuestVa::new(addr), page)
                .unwrap()
                .commit();
            child_kernel.dispatcher.record_dynamic_mapping(
                addr,
                page as u64,
                carrick_abi::LinuxProtFlags::READ | carrick_abi::LinuxProtFlags::WRITE,
                carrick_vfs::ProcMapSharing::Private,
                String::new(),
            );
            assert!(child_kernel.fatal_signal.record(FatalSignalRecord {
                image_generation: child_kernel.fatal_signal.current_generation(),
                tid: child_context.thread().key().tid,
                signo: 11,
                code: 1,
                addr,
            }));

            let tid = ThreadId::synthetic_for_tests(child_pid);
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(tid)),
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                child_kernel.process_fork_barrier.clone(),
                child_kernel.crash_capture.clone(),
                Some(Arc::clone(child_context.thread())),
                Some(child_process.pid()),
                child_context.thread().key().tid,
                child_kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(child_context.retain_exact());
            let mut engine = CrashCaptureTestEngine {
                guest_memory: [(addr, vec![0xa5; page])].into(),
                core_owner: Some(child_context.shared().mm().id().raw()),
                ..Default::default()
            };
            let mut job = suffix_failure_test_job(
                &child_kernel,
                state,
                HvpatchProductionPhase::Resident,
                None,
            );
            let registration = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .unwrap();
            let leader = scheduler.take(&registration).unwrap();
            assert_eq!(leader.thread().key(), root.thread().key());
            scheduler
                .settle_blocked(
                    leader,
                    carrick_kernel::kernel::objects::BlockedReason::ChildState,
                )
                .unwrap();
            let mut running = scheduler.take(&registration).unwrap();
            assert_eq!(running.thread().key(), child_context.thread().key());
            let reject_descendant = |_, _| unreachable!();
            let mut submission = executor::ExecutorSubmissionContext {
                registration: Some(&registration),
                scheduler: &scheduler,
                publish_test_descendant: &reject_descendant,
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::new(Some(running.take_lease())),
                exec_replacement: None,
            };
            let need_resched = std::sync::atomic::AtomicBool::new(false);

            let outcome = VcpuLoopOutcome::ProcessExit(Box::new(assemble_run_result(
                &child_kernel,
                128 + 11,
                Some(11),
                0,
                false,
            )));
            let mut exit = job.begin_persistent_process_terminal(
                &mut engine,
                PersistentTerminal::from_outcome(outcome),
                child_context.retain_exact(),
            );
            for _ in 0..8 {
                if !matches!(exit, executor::ExecutorExit::Yielded) {
                    break;
                }
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                exit = job
                    .poll_with_engine_typed(&mut engine, &mut control)
                    .unwrap();
            }
            assert!(
                matches!(exit, executor::ExecutorExit::Exited),
                "the child terminal completes: {exit:?}"
            );
            let lease = submission.take_execution_lease().unwrap();
            running.restore_lease(lease).unwrap();
            scheduler.settle_exited(running).unwrap();
            scheduler.close();

            match root
                .kernel()
                .wait_child(
                    root.task().key().id,
                    Some(child_context.task().key().id),
                    carrick_kernel::kernel::WaitMode::Consume,
                )
                .expect("reap exited child")
            {
                carrick_kernel::kernel::WaitOutcome::Exited(zombie) => zombie.status.raw(),
                other => panic!("expected exited child zombie, got {other:?}"),
            }
        };

        assert_eq!(
            run_child_sigsegv(72_745, 72_746, "/"),
            11 | 0x80,
            "published core publication receipt sets WCOREDUMP in wait status"
        );
        assert_eq!(
            run_child_sigsegv(72_747, 72_748, "/missing-core-dir"),
            11,
            "failed core publication keeps CoreReceipt::UNPUBLISHED and leaves WCOREDUMP clear"
        );
    }

    /// #1733: after fork, EL1 resolves an owner MM's copy-on-write writes
    /// with grants and leaves each completion USED in the MM's 64-record
    /// probe chain until the host settles it. Only an exclusion of the MM's
    /// EL1 editor settles, and the EL0 fault arm offered the fault to the
    /// engine's refill without one, so a parent that wrote more than a
    /// chain's worth of COW pages found the chain full: the refill published
    /// nothing and the host denied the write (SIGSEGV after correct output
    /// in `py-fork`/`py-subproc`). The fault arm must settle first and keep
    /// EL1 excluded while the resolver refills.
    #[test]
    fn serial_host_el0_cow_fault_refills_a_chain_full_of_used_grants() {
        use carrick_el1_abi::{
            COW_GRANT_PROBES, COW_GRANT_SIZE, CowGrantCompletion, CowGrantPurpose, ExcludedEditor,
        };
        use carrick_el1_linux::mm_portal::test_support::{ROOT, Region, admit_notified};
        use std::num::NonZeroU64;

        /// The carrier's settlement, reduced to the pool bookkeeping. The
        /// installation is process-wide and outlives this test: later serial
        /// tests exclude editors with no EL1 region, so it settles nothing
        /// there.
        struct FreeCompletions;
        impl carrick_el1_abi::CowGrantSettlement for FreeCompletions {
            fn settle(&self, excluded: &ExcludedEditor<'_>) {
                let Some(pool) = carrick_el1_abi::cow_grant_pool_host() else {
                    return;
                };
                let completions: Vec<_> = pool.completions(excluded).collect();
                for completion in completions {
                    assert!(pool.finish(excluded, &completion.grant));
                }
            }
            fn release(&self, _: &ExcludedEditor<'_>) {}
        }
        fn backing(n: u64) -> carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
            let id = NonZeroU64::new(n).unwrap();
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: id,
                mapping_id: id,
                owner_generation: id,
                inventory_revision: id,
            }
        }
        const GRANT_BASE: u64 = 0x40_0000_0000;
        const VA: u64 = 0x40_0000_0000;

        let (_runtime, scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_751, SyscallDispatcher::new());
        let mm = root.shared().mm().id();
        // The forked child: a second live process with its own MM, whose
        // completions share the carrier-wide pool with the parent's.
        let child =
            root.kernel()
                .reserve_fork(
                    &root,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::empty(),
                    )
                    .unwrap(),
                    "cow-child".to_owned(),
                    None,
                )
                .unwrap()
                .prepare_reference(ThreadId::synthetic_for_tests(72_752))
                .unwrap()
                .commit()
                .unwrap()
                .into_parts()
                .unwrap()
                .0;
        let child_mm = child.shared().mm().id();
        assert_ne!(child_mm, mm);
        let region = Box::leak(Box::new(Region::new()));
        admit_notified(region, mm.raw(), ROOT, 1, 0);
        admit_notified(region, child_mm.raw(), ROOT + 0x4000_0000, 1, 0);
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.ptr.as_ptr());
        // A `GuestGrant` carrier (row 7): the settlement is installed.
        assert!(
            carrick_kernel::kernel::mm_occupancy::install_guest_cow_settlement(
                carrick_core_abi::carrier_capabilities::CarrierCapabilities::decode_from_wire(
                    (1 << 16) | (1 << 8) | 1,
                    1,
                    1 << 20,
                ),
                Arc::new(FreeCompletions),
            )
        );
        let zone: &'static carrick_el1_abi::ZoneTables = region.zone();
        crate::host_globals_tests::with_test_zone(zone, || {
            let pool = carrick_el1_abi::cow_grant_pool_host().unwrap();
            let index = zone
                .spaces
                .find(mm.raw())
                .expect("the MM's space is published");
            // EL1 used every grant of the parent's chain (64 USED
            // completions) and a few of the live child's.
            let used = |key: u64, n: u64| {
                let ipa = GRANT_BASE + n * COW_GRANT_SIZE;
                pool.publish(key, ipa, backing(n + 1)).unwrap();
                let grant = pool.claim(key, 0).unwrap();
                assert!(pool.complete(&CowGrantCompletion {
                    purpose: CowGrantPurpose::UserWrite,
                    grant,
                    span_va: VA + n * COW_GRANT_SIZE,
                    span_len: COW_GRANT_SIZE,
                    old_ipa: 0x80_0000_0000 + n * COW_GRANT_SIZE,
                    new_ipa: grant.physical_ipa,
                    tables_linked: 0,
                }));
            };
            for n in 0..COW_GRANT_PROBES as u64 {
                used(mm.raw(), n);
            }
            for n in 0..4 {
                used(child_mm.raw(), 0x100 + n);
            }
            let child_completions = || pool.has_completions_for(child_mm.raw());
            let refill_ipa = GRANT_BASE + COW_GRANT_PROBES as u64 * COW_GRANT_SIZE;
            assert!(
                pool.publish(mm.raw(), refill_ipa, backing(1_000)).is_none(),
                "the chain is full of USED completions"
            );

            // The HVF resolver's first step: refill the chain for EL1 to
            // retry the write. Record what it found.
            let observed = Arc::new(Mutex::new(None));
            let record = Arc::clone(&observed);
            let mut engine = CrashCaptureTestEngine {
                frame_cow_fault: Some(Box::new(move |_, _| {
                    let excluded =
                        zone.spaces.gate(index) != 0 && zone.spaces.active_editor(index).is_none();
                    let published = pool.publish(mm.raw(), refill_ipa, backing(1_000)).is_some();
                    *record.lock() = Some((excluded, published));
                    carrick_hal::CowFaultResolution::NotCow
                })),
                ..Default::default()
            };
            let tid = ThreadId::synthetic_for_tests(72_751);
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(tid)),
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.zone_mm = Some(mm.raw());
            let mut job =
                suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
            // A data abort, write, permission fault at level 3, from EL0.
            let syndrome = (0x24 << 26) | (1 << 25) | (1 << 6) | 0x0f;
            let _ = job
                .resolve_el0_frame_cow_fault(&mut engine, syndrome, VA + 0x10)
                .unwrap();

            assert_eq!(
                *observed.lock(),
                Some((true, true)),
                "(EL1 excluded, refill published) while the resolver ran"
            );
            assert!(
                !pool.has_completions_for(mm.raw()),
                "every completion of the parent was settled"
            );
            assert!(
                child_completions(),
                "the child's completions belong to the child's settlement"
            );
            assert!(child.exact_thread_is_live() && root.exact_thread_is_live());
            assert_eq!(
                zone.spaces.gate(index),
                0,
                "the exclusion ends with the resolver"
            );
        });
        scheduler.close();
    }

    /// The forkexecstorm wedge: the parked executor's barrier callback woke
    /// only on `Released`, while `publish_quiesce_event` consumes every
    /// one-shot listener on ANY event. A `Raised` from the next fork on a
    /// shared per-mm barrier therefore ate the subscription and the waiter
    /// never saw the `Released` that followed. The callback must wake on any
    /// event; the run-loop top re-checks `is_quiescing()` and re-parks.
    #[test]
    fn process_quiesce_callback_wakes_on_any_barrier_event() {
        let source = include_str!("binding.rs");
        let start = source
            .find("fn suspend_for_process_quiesce(")
            .expect("suspend_for_process_quiesce");
        let end = source[start..]
            .find("fn suspend_for_job_control(")
            .map(|offset| start + offset)
            .expect("suspend_for_job_control");
        let body = &source[start..end];
        let callback = body
            .find("barrier.subscribe_quiesce(")
            .expect("the barrier subscription");
        let callback_end = body[callback..]
            .find("}),")
            .map(|offset| callback + offset)
            .expect("the subscription callback closes");
        let callback_body = &body[callback..callback_end];
        assert!(
            !callback_body.contains("event.kind"),
            "the quiesce wake callback must not filter on the event kind: a Raised event consumes the one-shot listener"
        );
        assert!(
            callback_body.contains("wake_scheduler.wake(thread)"),
            "the quiesce wake callback must wake the parked thread"
        );
    }

    #[test]
    fn guest_run_accounting_uses_non_aliasing_engine_receipts() {
        let source = include_str!("binding.rs");
        assert!(!source.contains(concat!("this_thread_", "slot")));
        assert!(!source.contains(concat!("slot_", "us(")));
        assert!(source.contains(concat!("take_guest_run_", "receipt_ns")));
    }

    #[test]
    fn initial_execution_authority_precedes_registration_and_guest_run() {
        let source = include_str!("binding.rs");
        // The welded loop published the initial execution authority inline and
        // then registered the vCPU and ran the guest in the same function. The
        // persistent path publishes it in `prepare_initial_runner_handoff`,
        // whose start gate the executor must have claimed before any guest run,
        // so the ordering is asserted where it now lives.
        let handoff = source
            .split("fn prepare_initial_runner_handoff")
            .nth(1)
            .and_then(|tail| tail.split("fn trap_watchdog_decision").next())
            .expect("initial runner handoff body");
        let publish = handoff
            .find(concat!(
                "publish_initial_",
                "task_state_gated(context.thread(), state)"
            ))
            .expect("initial task state must be published through its claimability gate");
        let gate = handoff
            .find("take_opened_start_gate(generation)")
            .expect("claimed start gate");
        assert!(
            publish < gate,
            "the start gate is claimed only after the initial task state is published"
        );
    }

    fn alias_context(pid: i32) -> carrick_kernel::kernel::KernelContext {
        let bootstrap = carrick_kernel::kernel::RootBootstrap::for_reference_model(
            pid,
            ThreadId::synthetic_for_tests(pid),
            "alias-inventory".to_owned(),
        )
        .expect("root bootstrap");
        carrick_kernel::kernel::Kernel::bootstrap_root(bootstrap)
            .expect("root kernel")
            .1
    }

    fn mock_alias_commit(
        context: &carrick_kernel::kernel::KernelContext,
    ) -> carrick_hal::FrameInventoryCommit<()> {
        let capacity = carrick_hal::FrameEventCapacity::for_event_count(2).expect("capacity");
        let mut reservation = context
            .kernel()
            .reserve_frame_inventory(1, 1, capacity)
            .expect("reservation");
        let transaction = reservation.transaction();
        let frame = reservation.claim_frame().expect("frame candidate");
        let mapping = reservation.claim_mapping().expect("mapping candidate");
        let generation = carrick_hal::MappingGeneration::from_backend_counter(
            NonZeroU64::new(1).expect("generation"),
        );
        reservation
            .push(carrick_hal::FrameInventoryEvent::PrepareMapping {
                transaction,
                frame,
                mapping,
                generation,
                gpa: carrick_guest_mem::Gpa::new(0x8000),
                length: carrick_hal::FrameLength::from_mapping_extent(
                    NonZeroU64::new(0x4000).expect("length"),
                ),
                permissions: carrick_hal::MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            })
            .expect("prepare event");
        reservation
            .push(carrick_hal::FrameInventoryEvent::PublishMapping {
                transaction,
                mapping,
                generation,
            })
            .expect("publish event");
        reservation.commit(())
    }

    /// The backend's shared-frame registry makes a freshly staged shared-file
    /// frame reusable by the next installer of the same file from staging
    /// time, and a reuser's batch does not reserve that frame; the authority
    /// accepts the reuse only if the frame is already published. So the
    /// install arm must publish while it still holds the AliasMap topology
    /// lock. Publishing after the release produced the 2026-09-08 silent
    /// `UnreservedFrame` carrier abort under concurrent MAP_SHARED installs.
    #[test]
    fn alias_install_publishes_inventory_before_releasing_the_topology_lock() {
        let source = include_str!("mod.rs");
        let (_, helper_sig) = source
            .split_once("fn apply_hvpatch_alias_frame_inventory(")
            .expect("apply_hvpatch_alias_frame_inventory helper exists");
        let (helper_sig, _) = helper_sig
            .split_once(") -> Result<(), carrick_kernel::kernel::FrameInventoryError>")
            .expect("apply_hvpatch_alias_frame_inventory signature ends with Result");
        assert!(
            helper_sig.contains("_registry: &crate::fork_quiesce::FrameRegistryGuard<'_>"),
            "apply_hvpatch_alias_frame_inventory must require a live FrameRegistryGuard reference"
        );
        let helper = source
            .split("fn install_hvpatch_host_alias(")
            .nth(1)
            .expect("the alias-install helper exists");
        let helper = helper
            .split("\n    pub(super) fn complete_returned(")
            .next()
            .expect("the alias-install helper ends before complete_returned");
        assert!(
            !helper.contains("acquire_topology_lock("),
            "install_hvpatch_host_alias must not acquire the carrier topology lock"
        );
        let acquire = helper
            .find("FrameRegistryGuard::acquire(")
            .expect("the helper acquires the leaf FrameRegistryGuard");
        // Anchor after the backend commit is taken: the failed-install
        // rollback above it drops the lock too, and must not satisfy this.
        let tail = helper
            .split("engine.take_alias_inventory()")
            .nth(1)
            .expect("the helper takes the backend alias commit");
        let publish = tail
            .find("apply_hvpatch_alias_frame_inventory(kernel_context, commit, &registry)")
            .expect("the helper publishes the alias inventory under &registry");
        let release = tail
            .find("drop(registry);")
            .expect("the helper releases the registry guard after the commit is taken");
        let take_offset = helper
            .find("engine.take_alias_inventory()")
            .expect("the helper takes the backend alias commit");
        assert!(
            acquire < take_offset + publish,
            "FrameRegistryGuard::acquire must precede alias inventory publication"
        );
        assert!(
            publish < release,
            "alias inventory publication must complete under the leaf registry guard"
        );
    }

    /// On the guest-owned lane the backend applies the alias inventory
    /// itself, before its EL1 `MapAlias` names the applied revision, so the
    /// install helper must accept an absent commit there — and only there — and
    /// must refuse a guest-lane commit the backend left unapplied.
    #[test]
    fn alias_install_accepts_a_backend_applied_commit_only_on_the_guest_lane() {
        let source = include_str!("mod.rs");
        let helper = source
            .split("fn install_hvpatch_host_alias(")
            .nth(1)
            .and_then(|body| body.split("\n    pub(super) fn complete_returned(").next())
            .expect("the alias-install helper");
        let normalized = helper.split_whitespace().collect::<Vec<_>>().join(" ");
        let lane = normalized
            .find("let guest_lane = engine.live_descriptor_owner()")
            .expect("the helper reads the MM's descriptor lane");
        let install = normalized
            .find(".map_host_alias(va, ipa, len, &payload, backing)")
            .expect("the helper installs the alias");
        assert!(lane < install, "the lane is fixed before the backend runs");
        let take = helper
            .split("match (engine.take_alias_inventory(), guest_lane)")
            .nth(1)
            .expect("commit handling is keyed by the lane");
        assert!(take.contains("(Some(commit), false) => Some(commit)"));
        assert!(take.contains("(None, true) => None"));
        let missing = take
            .split("(None, false) =>")
            .nth(1)
            .expect("a host-lane missing commit is refused");
        assert!(missing.contains("Site::InventoryCommitMissing"));
        let unapplied = take
            .split("(Some(_), true) =>")
            .nth(1)
            .expect("a guest-lane unapplied commit is refused");
        assert!(unapplied.contains("return Err(refuse("));
    }

    #[test]
    fn alias_inventory_applies_to_the_syscall_context_mm() {
        let context = alias_context(67_103);
        let exact_mm = context.shared().mm().id();
        let commit = mock_alias_commit(&context);

        apply_alias_frame_inventory(&context, commit).expect("alias publication");

        let snapshot = context.kernel().frame_inventory().snapshot_for_mm(exact_mm);
        assert_eq!(snapshot.mappings.len(), 1);
        assert_eq!(
            snapshot.mappings[0].mm,
            carrick_kernel::kernel::FrameOwner::HostMm(exact_mm)
        );
    }

    #[test]
    fn hvpatch_migration_endpoint_routes_task_wake_to_exact_scheduler_generation() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("task context");
        let mm = context.shared().mm().id();
        context
            .thread()
            .publish_initial_task_state(carrick_kernel::kernel::objects::MigratableTaskState {
                cpu: carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                    carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                        gprs: [0; 31],
                        pc: 0x1000,
                        pstate: 0,
                        trap_pc: 0,
                        trap_pstate: 0,
                        sp_el0: 0x2000,
                        elr_el1: 0,
                        spsr_el1: 0,
                        ttbr0: 0,
                        ttbr1: 0,
                        tcr: 0,
                        sctlr_el1: 0,
                        mair_el1: 0,
                        vbar_el1: 0,
                        cpacr_el1: 0,
                        cntkctl_el1: 0,
                        tpidr_el1: 0,
                        actlr_el1: 0,
                        tpidr_el0: 0,
                        tpidrro_el0: 0,
                        contextidr_el1: 0,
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
                        mm_generation: mm.raw(),
                        asid_generation: mm.raw(),
                    },
                ),
                mm,
                asid_generation: mm.raw(),
            })
            .expect("initial scheduler state");
        let scheduler = Arc::new(carrick_kernel::kernel::scheduler::Scheduler::new(
            Arc::clone(context.kernel()),
        ));
        let directory = HvpatchRuntimeDirectory::default();
        directory
            .install_scheduler(Arc::clone(&scheduler))
            .expect("install packaged scheduler route");
        let kernel = Arc::new(KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            None,
            None,
        ));
        directory.register_endpoint(
            context.task().key(),
            Arc::downgrade(&kernel),
            context.task_binding(),
        );
        let compatibility_wake = Arc::new(EndpointRecordingWaker::default());
        context.task().set_waker(compatibility_wake.clone());

        #[cfg(feature = "conformance-metrics")]
        let scope = {
            let scope = carrick_observability::work_meter::WorkMeter::default().new_scope();
            context.kernel().set_work_scope(scope.clone());
            scope
        };
        directory.notify_child_exit(context.task().key(), context.kernel());
        #[cfg(feature = "conformance-metrics")]
        {
            use carrick_observability::work_meter::WorkMetric;
            let work = scope.snapshot().expect("live notification work");
            assert_eq!(
                work.get(WorkMetric::ChildExitNotificationThreadVisits),
                Some(1)
            );
            assert_eq!(
                work.get(WorkMetric::ChildExitNotificationWakeAttempts),
                Some(1)
            );
            assert_eq!(
                work.get(WorkMetric::ChildExitNotificationWakeDeliveries),
                Some(1)
            );
        }
        assert_eq!(scheduler.queued_len(), 1);
        assert_eq!(
            compatibility_wake
                .0
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "exact scheduler publication must not also invoke the broad compatibility waker"
        );
        assert!(matches!(
            context.thread().execution_state(),
            carrick_kernel::kernel::objects::ThreadExecutionState::Runnable { .. }
        ));
    }

    #[test]
    fn installed_scheduler_rejection_never_falls_back_to_broad_task_wake_authority() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("task context");
        let scheduler = Arc::new(carrick_kernel::kernel::scheduler::Scheduler::new(
            Arc::clone(context.kernel()),
        ));
        let directory = HvpatchRuntimeDirectory::default();
        directory
            .install_scheduler(scheduler)
            .expect("install packaged scheduler route");
        let kernel = Arc::new(KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            None,
            None,
        ));
        directory.register_endpoint(
            context.task().key(),
            Arc::downgrade(&kernel),
            context.task_binding(),
        );
        let compatibility_wake = Arc::new(EndpointRecordingWaker::default());
        context.task().set_waker(compatibility_wake.clone());

        directory.notify_child_exit(context.task().key(), context.kernel());

        assert_eq!(
            compatibility_wake
                .0
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a broad compatibility nudge cannot replace rejected scheduler authority"
        );
    }

    #[test]
    fn persistent_root_waits_for_physical_retirement_after_error_result() {
        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("retirement-only test job must not run")
            }
        }

        let result = HvpatchLoopResult::pending();
        let completion = continuation::LogicalJobCompletion::pending();
        let quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            completion.clone(),
        ));
        let launch = VcpuLoopLaunch::Persistent {
            liveness: ProcessGraphLiveness::unbound(),
            result: result.clone(),
            completion: completion.clone(),
            process_retirement: ProcessPhysicalRetirement::default(),
        };
        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            wait_tx.send(launch.wait()).expect("report root wait");
        });
        result.publish(Err(RuntimeError::Unsupported(
            "injected root failure".to_owned(),
        )));
        completion.publish();
        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "root error must not outrun physical binding retirement"
        );
        drop(quantum);
        match wait_rx.recv().expect("root wait result") {
            Err(error) => assert!(error.to_string().contains("injected root failure")),
            Ok(_) => panic!("injected root failure unexpectedly succeeded"),
        }
        waiter.join().expect("root waiter");
    }

    #[test]
    fn persistent_error_after_exit_starts_waits_for_process_physical_retirement() {
        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("retirement-only test job must not run")
            }
        }

        let result = HvpatchLoopResult::pending();
        let root_completion = continuation::LogicalJobCompletion::pending();
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let root_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            root_completion.clone(),
        ));
        let sibling_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            sibling_completion.clone(),
        ));
        let process_retirement = ProcessPhysicalRetirement::default();
        process_retirement.begin_process_exit();
        process_retirement
            .publish(vec![root_completion.clone(), sibling_completion.clone()])
            .unwrap();
        let launch = VcpuLoopLaunch::Persistent {
            liveness: ProcessGraphLiveness::unbound(),
            result: result.clone(),
            completion: root_completion.clone(),
            process_retirement,
        };

        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            wait_tx.send(launch.wait()).expect("report root wait");
        });
        result.publish(Err(RuntimeError::Unsupported(
            "injected terminal failure".to_owned(),
        )));
        root_completion.publish();
        sibling_completion.publish();
        drop(root_quantum);

        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "terminal error must not outrun sibling physical retirement"
        );
        drop(sibling_quantum);
        match wait_rx.recv().expect("root wait result") {
            Err(error) => assert!(error.to_string().contains("injected terminal failure")),
            Ok(_) => panic!("injected terminal failure unexpectedly succeeded"),
        }
        waiter.join().expect("root waiter");
    }

    #[test]
    fn pre_exit_executor_failure_reaps_late_clone_before_physical_retirement() {
        struct NeverPolled {
            _mount_owner: Option<Box<dyn Send>>,
        }

        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("retirement-only sibling job must not run")
            }
        }

        let dispatcher = SyscallDispatcher::new();
        let mut mounts = dispatcher.prepare_mount_retirement();
        let sibling_mount_owner: Box<dyn Send> = Box::new(dispatcher.archive_authority());
        drop(dispatcher);

        let (runtime, scheduler, kernel, root, process, generation) =
            test_carrier_graph_with_dispatcher!(72_430, SyscallDispatcher::new());
        let pending_clone = kernel
            .enroll_thread_clone()
            .admitted()
            .expect("hold one in-flight clone admission");
        let executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("register failing executor");
        let running = scheduler.take(&executor).expect("take failing root job");
        runtime
            .persistent_bindings()
            .retire(root.thread().key(), generation);

        let threads = VcpuThreadRegistry::default();
        let root_result = HvpatchLoopResult::pending();
        let root_completion = continuation::LogicalJobCompletion::pending();
        let root_settlement =
            HvpatchExternalTerminalSettlement::new(root_result.clone(), root_completion.clone());
        let sibling_result = HvpatchLoopResult::pending();
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let sibling_settlement =
            HvpatchExternalTerminalSettlement::new(sibling_result, sibling_completion.clone());
        enroll_persistent_process_member(&threads, &root_settlement);
        enroll_persistent_process_member(&threads, &sibling_settlement);

        let this_tid = ThreadId::synthetic_for_tests(72_430);
        let registry = Arc::new(ThreadRegistry::new(this_tid));
        let futex = Arc::new(FutexTable::new());
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::clone(&registry),
            futex,
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            threads.clone(),
            kicker,
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let production = ProductionHvpatchLoopJob {
            kernel: Arc::clone(&kernel),
            state,
            phase: HvpatchProductionPhase::Resident,
            registration_wait: None,
            slot_wait: None,
            terminal_settlement: root_settlement,
            terminal_result: None,
            completion: root_completion.clone(),
            traps: 0,
            budget_floor: 0,
            seen_signal_progress: signal_progress_count(),
            last_signal_progress: Instant::now(),
            terminal_runtime: PersistentTerminalRuntimeState::Resident,
            pending_terminal_retirement: None,
            pending_terminal_inventory: None,
            external_exec: None,
        };
        let root_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(HvpatchLoopJob::production(
                production,
                InjectedExecutionLeaseSlot::new(),
            )),
            root_completion.clone(),
        ));
        let root_binding = Arc::new(continuation::HvpatchTaskBinding::new(
            executor::TaskLoadIdentity {
                abi: carrick_abi::LinuxGuestAbi::Aarch64,
                version: 1,
                mm: root.shared().mm().id(),
                asid_generation: process.asid_generation(),
            },
            Arc::clone(&root_quantum),
            Box::new(72_430_u64),
        ));
        runtime
            .persistent_bindings()
            .publish(root.thread().key(), generation, Arc::clone(&root_binding))
            .expect("publish production failure binding");
        let sibling_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled {
                _mount_owner: Some(sibling_mount_owner),
            }),
            sibling_completion,
        ));
        let launch = VcpuLoopLaunch::Persistent {
            liveness: ProcessGraphLiveness::unbound(),
            result: root_result,
            completion: root_completion,
            process_retirement: kernel.process_physical_retirement.clone(),
        };

        assert!(
            executor::fail_running_and_retire_for_test::<continuation::HvpatchTaskBinding, _>(
                runtime.persistent_bindings().as_ref(),
                &scheduler,
                running,
                carrick_kernel::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
            )
            .is_none(),
            "exact failure settlement itself must succeed",
        );
        drop(root_binding);
        drop(root_quantum);

        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            wait_tx.send(launch.wait()).expect("report root wait");
        });
        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "pre-exit executor failure must not outrun sibling physical retirement"
        );
        assert!(
            mounts.prepare().is_err(),
            "the live sibling quantum still owns the exact mount table"
        );

        let late_tid = registry.register_child(0);
        let late_result = HvpatchLoopResult::pending();
        let late_completion = continuation::LogicalJobCompletion::pending();
        let late_settlement =
            HvpatchExternalTerminalSettlement::new(late_result, late_completion.clone());
        enroll_persistent_process_member(&threads, &late_settlement);
        let late_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled { _mount_owner: None }),
            late_completion.clone(),
        ));

        drop(pending_clone);
        let late_settlement_deadline = Instant::now() + Duration::from_secs(1);
        while !late_completion.is_finished() && Instant::now() < late_settlement_deadline {
            std::thread::yield_now();
        }
        assert!(
            late_completion.is_finished(),
            "post-stop admitted clone must be included in the exact member snapshot"
        );
        assert_eq!(
            kernel
                .take_process_terminal()
                .expect("terminal publication"),
            Some(Err("SnapshotRestoreFailed".to_owned())),
            "the process owner must preserve the executor failure reason"
        );
        assert!(
            !registry.is_live(late_tid),
            "post-stop admitted clone must be removed by a repeated sibling stop"
        );
        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "clone-drain completion must publish a receipt that still waits for the sibling"
        );
        drop(sibling_quantum);
        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "the exact receipt must retain the late child's physical quantum"
        );
        drop(late_quantum);
        assert!(matches!(
            wait_rx.recv().expect("root wait result"),
            Err(RuntimeError::CarrierFailed(_))
        ));
        waiter.join().expect("root waiter");
        mounts.prepare().expect("all physical mount owners retired");
        scheduler
            .unregister_executor(&executor)
            .expect("unregister failing executor");
        scheduler.close();
        scheduler.wait_closed();
    }

    /// Where a #2420 witness executor's worker dies.
    #[derive(Clone, Copy)]
    enum WitnessDeath {
        /// Running the task it claimed, as the HVF native service kills a
        /// worker (`native owed return of MM`).
        Running,
        /// At its first guest idle, holding no task.
        Idle,
    }

    /// A real pool worker whose backend dies at `death` with `error`. Every
    /// step around it, from the claim through the failure settlement on the
    /// production binding to the death verdict, is the production worker's.
    /// Only the pool's first worker dies at idle; any worker dies running.
    #[derive(Clone)]
    struct DyingExecutorFactory {
        death: WitnessDeath,
        error: &'static str,
        idle_victim_taken: Arc<std::sync::atomic::AtomicBool>,
    }

    impl DyingExecutorFactory {
        fn new(death: WitnessDeath, error: &'static str) -> Self {
            Self {
                death,
                error,
                idle_victim_taken: Arc::default(),
            }
        }
    }

    struct DyingExecutor {
        death: WitnessDeath,
        error: &'static str,
        idle_victim: bool,
        id: u64,
    }

    #[derive(Clone)]
    struct NoopWitnessKick;

    impl carrick_hal::VcpuKick for NoopWitnessKick {
        fn kick(&self) {}
    }

    impl executor::PersistentExecutorFactory for DyingExecutorFactory {
        type Executor = DyingExecutor;

        fn create(
            &self,
            registration: &carrick_kernel::kernel::ExecutorRegistration,
        ) -> Result<Self::Executor, TrapError> {
            Ok(DyingExecutor {
                death: self.death,
                error: self.error,
                idle_victim: !self
                    .idle_victim_taken
                    .swap(true, std::sync::atomic::Ordering::AcqRel),
                id: u64::from(registration.id().raw_for_probe()),
            })
        }
    }

    impl executor::PersistentExecutor for DyingExecutor {
        type TaskBinding = continuation::HvpatchTaskBinding;

        fn load(
            &mut self,
            task: &executor::RunnableTask<'_, Self::TaskBinding>,
        ) -> Result<(), TrapError> {
            task.validate_for_load().map(|_| ())
        }

        fn run_until_boundary(
            &mut self,
            _need_resched: &std::sync::atomic::AtomicBool,
            _submission: &mut executor::ExecutorSubmissionContext<'_>,
        ) -> Result<executor::ExecutorExit, TrapError> {
            Err(TrapError::Hypervisor(self.error.to_owned()))
        }

        fn take_cpu_receipt(&mut self) -> executor::ExecutorCpuReceipt {
            executor::ExecutorCpuReceipt::default()
        }

        fn hardware_kick(&self) -> Result<executor::ExactHardwareKick, TrapError> {
            executor::ExactHardwareKick::new(
                Box::new(NoopWitnessKick),
                self.id.max(1),
                executor::current_owner_thread_port(),
            )
        }

        fn save(
            &mut self,
            lease: carrick_kernel::kernel::objects::ThreadExecutionLease,
        ) -> Result<executor::SavedRunnable, executor::ExecutorSaveError> {
            Ok(executor::SavedRunnable::new(lease))
        }

        fn invalidate_asid(
            &mut self,
            _generation: crate::hvpatch::AsidGeneration,
        ) -> Result<(), TrapError> {
            Ok(())
        }

        fn audit_boundary(&mut self) -> Result<(), TrapError> {
            Ok(())
        }

        fn destroy(self) -> Result<(), TrapError> {
            Ok(())
        }

        fn has_physical_idle_lane(&self) -> bool {
            self.idle_victim && matches!(self.death, WitnessDeath::Idle)
        }

        fn arm_guest_idle(&mut self) -> Result<(), TrapError> {
            Err(TrapError::Hypervisor(self.error.to_owned()))
        }
    }

    fn start_dying_pool(
        runtime: &Arc<HvpatchRuntimeDirectory>,
        scheduler: &Arc<carrick_kernel::kernel::Scheduler>,
        factory: DyingExecutorFactory,
    ) -> executor::ExecutorPool<
        DyingExecutorFactory,
        executor::TaskBindingDirectory<continuation::HvpatchTaskBinding>,
    > {
        executor::ExecutorPool::start(
            executor::ExecutorPoolConfig {
                bound_workers: scheduler.cpu_count(),
                spare_executors: 0,
                vcpu_ceiling: scheduler.cpu_count(),
                reserve: 0,
            },
            Arc::clone(scheduler),
            Arc::new(factory),
            Arc::clone(runtime.persistent_bindings()),
            executor::ExecutorBoundaryAudit,
        )
        .expect("start the dying worker's pool")
    }

    /// The run's liveness, bound to the carrier's kernel and scheduler as
    /// `HvpatchRuntimeDirectory::process_graph_liveness` binds it.
    fn witness_liveness(
        kernel: &Arc<carrick_kernel::kernel::Kernel>,
        scheduler: &Arc<carrick_kernel::kernel::Scheduler>,
    ) -> ProcessGraphLiveness {
        ProcessGraphLiveness {
            kernel: Some(Arc::downgrade(kernel)),
            scheduler: Some(Arc::clone(scheduler)),
            recorded: Arc::default(),
            fixed_census: None,
            poll: Duration::from_millis(10),
            confirm: crate::vcpu_loop::outcome::LIVENESS_CONFIRM,
        }
    }

    fn assert_executor_died(result: Result<VcpuLoopOutcome, RuntimeError>, death: &str) {
        let error = result.expect_err("a dead executor's run ends with an error");
        let text = error.to_string();
        let RuntimeError::KernelAborted { post_mortem, .. } = &error else {
            panic!("the death is a carrier-terminal abort with a post-mortem: {text}");
        };
        assert!(
            matches!(
                post_mortem.reason,
                carrick_kernel::kernel::debug::AbortReason::ExecutorDied { .. }
            ),
            "the post-mortem names the executor death: {text}"
        );
        assert!(
            text.contains("executor worker died index=") && text.contains(death),
            "the run's error carries the worker's exact error: {text}"
        );
    }

    /// #2420, HVF claimed-root death: the worker dies running the root, so
    /// its failure settlement on the production binding publishes the root's
    /// generic carrier failure. The run must end with the death verdict and
    /// the worker's own error, at once, while a parked sibling still holds
    /// its quantum; before the fix the wait returned the settlement's generic
    /// failure and stalled on that sibling's retirement.
    #[test]
    fn claimed_root_executor_death_ends_the_launch_wait_with_its_verdict() {
        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("the parked sibling never runs")
            }
        }
        const DEATH: &str = "hypervisor operation failed: native owed return of MM";

        let (runtime, scheduler, kernel, root, process, generation) =
            test_carrier_graph_with_dispatcher!(72_440, SyscallDispatcher::new());
        runtime
            .persistent_bindings()
            .retire(root.thread().key(), generation);

        let threads = VcpuThreadRegistry::default();
        let root_result = HvpatchLoopResult::pending();
        let root_completion = continuation::LogicalJobCompletion::pending();
        let root_settlement =
            HvpatchExternalTerminalSettlement::new(root_result.clone(), root_completion.clone());
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let sibling_settlement = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            sibling_completion.clone(),
        );
        enroll_persistent_process_member(&threads, &root_settlement);
        enroll_persistent_process_member(&threads, &sibling_settlement);

        let this_tid = ThreadId::synthetic_for_tests(72_440);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            threads.clone(),
            kicker,
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let production = ProductionHvpatchLoopJob {
            kernel: Arc::clone(&kernel),
            state,
            phase: HvpatchProductionPhase::Resident,
            registration_wait: None,
            slot_wait: None,
            terminal_settlement: root_settlement,
            terminal_result: None,
            completion: root_completion.clone(),
            traps: 0,
            budget_floor: 0,
            seen_signal_progress: signal_progress_count(),
            last_signal_progress: Instant::now(),
            terminal_runtime: PersistentTerminalRuntimeState::Resident,
            pending_terminal_retirement: None,
            pending_terminal_inventory: None,
            external_exec: None,
        };
        let root_binding = Arc::new(continuation::HvpatchTaskBinding::new(
            executor::TaskLoadIdentity {
                abi: carrick_abi::LinuxGuestAbi::Aarch64,
                version: 1,
                mm: root.shared().mm().id(),
                asid_generation: process.asid_generation(),
            },
            Arc::new(continuation::HvpatchTaskQuantum::new(
                Box::new(HvpatchLoopJob::production(
                    production,
                    InjectedExecutionLeaseSlot::new(),
                )),
                root_completion.clone(),
            )),
            Box::new(72_440_u64),
        ));
        runtime
            .persistent_bindings()
            .publish(root.thread().key(), generation, root_binding)
            .expect("publish the production root binding");
        let sibling_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            sibling_completion,
        ));
        let launch = VcpuLoopLaunch::Persistent {
            liveness: witness_liveness(root.kernel(), &scheduler),
            result: root_result,
            completion: root_completion,
            process_retirement: kernel.process_physical_retirement.clone(),
        };

        let pool = start_dying_pool(
            &runtime,
            &scheduler,
            DyingExecutorFactory::new(WitnessDeath::Running, DEATH),
        );
        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            let _ = wait_tx.send((launch.wait(), started.elapsed()));
        });
        // Bounded by the harness, never by the product.
        let (result, waited) = wait_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the launch wait must end");
        assert_executor_died(result, DEATH);
        assert!(
            waited < PHYSICAL_JOB_RETIREMENT_TIMEOUT,
            "the verdict must not wait out a parked sibling's retirement ({waited:?})"
        );
        waiter.join().expect("launch waiter");

        let shutdown = pool
            .shutdown()
            .expect_err("the worker failure stays visible at shutdown");
        assert!(shutdown.to_string().contains(DEATH));
        drop(sibling_quantum);
    }

    /// #2420, unsupervised retirement wait: a non-last leader exits raw, so
    /// the root's launch wait parks on the process's physical retirement for
    /// its live sibling. A worker then dies holding nothing; the sibling may
    /// never run again, so the wait must end with the death verdict. Before
    /// the fix it parked forever.
    #[test]
    fn leader_raw_exit_retirement_wait_ends_with_executor_death() {
        struct NeverPolled;
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("the parked sibling never runs")
            }
        }
        const DEATH: &str = "hypervisor operation failed: native service custody mismatch";

        let (runtime, scheduler, kernel, root, _process, _generation) =
            test_carrier_graph_with_dispatcher!(72_450, SyscallDispatcher::new());
        // The leader's own scheduler row is off the run queue for the whole
        // witness: no live worker has guest work to run.
        let leader_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("register the leader's executor");
        let leader_row = scheduler
            .take(&leader_executor)
            .expect("take the exited leader's row");
        let threads = VcpuThreadRegistry::default();
        let root_result = HvpatchLoopResult::pending();
        let root_completion = continuation::LogicalJobCompletion::pending();
        let root_settlement =
            HvpatchExternalTerminalSettlement::new(root_result.clone(), root_completion.clone());
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let sibling_settlement = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            sibling_completion.clone(),
        );
        enroll_persistent_process_member(&threads, &root_settlement);
        enroll_persistent_process_member(&threads, &sibling_settlement);
        let root_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            root_completion.clone(),
        ));
        let sibling_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled),
            sibling_completion,
        ));
        let launch = VcpuLoopLaunch::Persistent {
            liveness: witness_liveness(root.kernel(), &scheduler),
            result: root_result.clone(),
            completion: root_completion.clone(),
            process_retirement: kernel.process_physical_retirement.clone(),
        };

        // The leader's raw `exit`: its own job ends `ThreadDone` and retires,
        // and no member has begun the process exit.
        root_result.publish(Ok(VcpuLoopOutcome::ThreadDone));
        root_completion.publish();
        drop(root_quantum);
        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let _ = wait_tx.send(launch.wait());
        });
        assert!(
            wait_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "the leader's wait parks for its live sibling"
        );

        let pool = start_dying_pool(
            &runtime,
            &scheduler,
            DyingExecutorFactory::new(WitnessDeath::Idle, DEATH),
        );
        // Bounded by the harness, never by the product.
        let result = wait_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("an executor death must end the retirement wait, not park it");
        assert_executor_died(result, DEATH);
        waiter.join().expect("launch waiter");

        assert!(
            executor::fail_running_and_retire_for_test::<continuation::HvpatchTaskBinding, _>(
                runtime.persistent_bindings().as_ref(),
                &scheduler,
                leader_row,
                carrick_kernel::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
            )
            .is_none(),
            "settle the leader's row for teardown"
        );
        scheduler
            .unregister_executor(&leader_executor)
            .expect("unregister the leader's executor");
        let shutdown = pool
            .shutdown()
            .expect_err("the worker failure stays visible at shutdown");
        assert!(shutdown.to_string().contains(DEATH));
        drop(sibling_quantum);
    }

    #[test]
    fn persistent_root_wait_does_not_outrun_sibling_terminal_mount_owner() {
        struct NeverPolled {
            _mount_owner: Option<Box<dyn Send>>,
        }
        impl continuation::PersistentQuantumJob for NeverPolled {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut executor::HvpatchQuantumControl<'_, '_>,
            ) -> executor::ExecutorExit {
                unreachable!("retirement-only test job must not run")
            }
        }

        let dispatcher = SyscallDispatcher::new();
        let mut mounts = dispatcher.prepare_mount_retirement();
        let sibling_mount_owner: Box<dyn Send> = Box::new(dispatcher.archive_authority());
        drop(dispatcher);

        let root_result = HvpatchLoopResult::pending();
        let root_completion = continuation::LogicalJobCompletion::pending();
        let root_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled { _mount_owner: None }),
            root_completion.clone(),
        ));
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let sibling_quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
            Box::new(NeverPolled {
                _mount_owner: Some(sibling_mount_owner),
            }),
            sibling_completion.clone(),
        ));
        let launch = VcpuLoopLaunch::Persistent {
            liveness: ProcessGraphLiveness::unbound(),
            result: root_result.clone(),
            completion: root_completion.clone(),
            process_retirement: {
                let retirement = ProcessPhysicalRetirement::default();
                retirement
                    .publish(vec![root_completion.clone(), sibling_completion.clone()])
                    .unwrap();
                retirement
            },
        };

        let (wait_tx, wait_rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            wait_tx.send(launch.wait()).expect("report root wait");
        });
        root_result.publish(Ok(VcpuLoopOutcome::ThreadDone));
        root_completion.publish();
        sibling_completion.publish();
        drop(root_quantum);

        assert!(
            wait_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "root process wait must retain the sibling owner's physical completion"
        );
        assert!(
            mounts.prepare().is_err(),
            "the live sibling quantum still owns the exact mount table"
        );

        drop(sibling_quantum);
        assert!(matches!(
            wait_rx.recv().expect("root wait result"),
            Ok(VcpuLoopOutcome::ThreadDone)
        ));
        waiter.join().expect("root waiter");
        mounts.prepare().expect("all physical mount owners retired");
    }

    #[test]
    fn exec_replacement_treats_removed_sibling_as_done_after_flag_clears() {
        let owner = ThreadId::synthetic_for_tests(1000);
        let registry = ThreadRegistry::new(owner);
        let sibling = registry.register_child(0);

        let removed = registry.remove_all_except(owner);
        assert!(removed.contains(&sibling));
        crate::fork_quiesce::end_exec_replacement();

        assert!(thread_should_finish_for_exec_replacement(
            &registry, sibling
        ));
    }

    #[test]
    fn trap_watchdog_keeps_running_below_count_prefilter() {
        // Below the count pre-filter, the wall clock is irrelevant — never trip,
        // even after a long elapsed window.
        assert_eq!(
            trap_watchdog_decision(
                100,
                1000,
                || Duration::from_secs(60),
                || Duration::from_secs(30)
            ),
            TrapWatchdog::KeepRunning
        );
        // Exactly AT the count threshold is still under (the guard uses `>`).
        assert_eq!(
            trap_watchdog_decision(
                1000,
                1000,
                || Duration::from_secs(60),
                || Duration::from_secs(30)
            ),
            TrapWatchdog::KeepRunning
        );
    }

    #[test]
    fn trap_watchdog_resets_budget_when_count_exceeded_but_wall_intact() {
        // Over the count pre-filter but the guest made wall-clock progress
        // recently (a syscall-bound-but-progressing loop) → reset, do not abort.
        assert_eq!(
            trap_watchdog_decision(
                1001,
                1000,
                || Duration::from_millis(100),
                || Duration::from_secs(30)
            ),
            TrapWatchdog::ResetBudget
        );
        // Just under the wall window is still a reset (the trip uses `>=`).
        assert_eq!(
            trap_watchdog_decision(
                2_000_000,
                1000,
                || Duration::from_millis(29_999),
                || Duration::from_millis(30_000)
            ),
            TrapWatchdog::ResetBudget
        );
    }

    #[test]
    fn trap_watchdog_trips_on_count_and_wall_stall() {
        // Over the count pre-filter AND no progress for >= max_wall → abort.
        // The boundary is inclusive (`>=`): exactly max_wall trips.
        assert_eq!(
            trap_watchdog_decision(
                1001,
                1000,
                || Duration::from_secs(30),
                || Duration::from_secs(30)
            ),
            TrapWatchdog::Trip
        );
        assert_eq!(
            trap_watchdog_decision(
                1_000_000,
                1000,
                || Duration::from_secs(45),
                || Duration::from_secs(30)
            ),
            TrapWatchdog::Trip
        );
    }

    #[test]
    fn trap_watchdog_decision_gates_clock_and_window_reads() {
        use std::cell::Cell;

        let clock_reads = Cell::new(0_usize);
        let window_reads = Cell::new(0_usize);
        let clock = || {
            clock_reads.set(clock_reads.get() + 1);
            Duration::from_secs(10)
        };
        let window = || {
            window_reads.set(window_reads.get() + 1);
            Duration::from_secs(30)
        };

        // 1. Below threshold: zero clock/window reads.
        let decision = trap_watchdog_decision(500, 1000, clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            0,
            "below count prefilter must perform 0 clock reads"
        );
        assert_eq!(
            window_reads.get(),
            0,
            "below count prefilter must perform 0 window reads"
        );

        // 2. Exactly at threshold: zero clock/window reads.
        let decision = trap_watchdog_decision(1000, 1000, clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            0,
            "exact count threshold must perform 0 clock reads"
        );
        assert_eq!(
            window_reads.get(),
            0,
            "exact count threshold must perform 0 window reads"
        );

        // 3. usize::MAX threshold (ecosystem invocation): zero clock/window reads.
        let decision = trap_watchdog_decision(10_000_000, usize::MAX, clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            0,
            "usize::MAX threshold must perform 0 clock reads"
        );
        assert_eq!(
            window_reads.get(),
            0,
            "usize::MAX threshold must perform 0 window reads"
        );

        // 4. Above threshold: exactly 1 clock read and 1 window read.
        let decision = trap_watchdog_decision(1001, 1000, clock, window);
        assert_eq!(decision, TrapWatchdog::ResetBudget);
        assert_eq!(
            clock_reads.get(),
            1,
            "above count threshold must perform 1 clock read"
        );
        assert_eq!(
            window_reads.get(),
            1,
            "above count threshold must perform 1 window read"
        );
    }

    #[test]
    fn trap_watchdog_step_seam_proves_call_path_zero_reads_and_signal_reset() {
        use std::cell::Cell;

        let (process, root) = crate::hvpatch::process_context_for_tests(70_222);
        let dispatcher = SyscallDispatcher::new();
        dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
        let kernel = Arc::new(KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            Some(process.clone()),
            None,
        ));
        let this_tid = ThreadId::synthetic_for_tests(70_222);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);

        let clock_reads = Cell::new(0_usize);
        let window_reads = Cell::new(0_usize);
        let clock = |_last: &Instant| {
            clock_reads.set(clock_reads.get() + 1);
            Duration::from_millis(100)
        };
        let window = || {
            window_reads.set(window_reads.get() + 1);
            Duration::from_secs(30)
        };

        // Below threshold (traps = 500, max_traps = 1000): 0 clock reads, 0 window reads.
        job.traps = 500;
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            0,
            "call path below count threshold must perform 0 clock reads"
        );
        assert_eq!(
            window_reads.get(),
            0,
            "call path below count threshold must perform 0 window reads"
        );

        // Exactly at threshold (traps = 1000, max_traps = 1000): 0 clock reads, 0 window reads.
        job.traps = 1000;
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            0,
            "call path at exact count threshold must perform 0 clock reads"
        );
        assert_eq!(
            window_reads.get(),
            0,
            "call path at exact count threshold must perform 0 window reads"
        );

        // Above threshold (traps = 1001, max_traps = 1000): 1 clock read, 1 window read -> ResetBudget.
        job.traps = 1001;
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::ResetBudget);
        assert_eq!(
            clock_reads.get(),
            1,
            "call path above count threshold must read clock"
        );
        assert_eq!(
            window_reads.get(),
            1,
            "call path above count threshold must read window"
        );
        assert_eq!(
            job.budget_floor, 1001,
            "budget floor must reset to current traps on ResetBudget"
        );

        // Next step after budget reset (traps = 1002, budget_floor = 1001, delta = 1 <= 1000): 0 reads.
        job.traps = 1002;
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            1,
            "call path after budget reset must perform 0 new clock reads"
        );
        assert_eq!(
            window_reads.get(),
            1,
            "call path after budget reset must perform 0 new window reads"
        );

        // Now test max_traps = usize::MAX (ecosystem workload pattern)
        job.state.max_traps = usize::MAX;
        job.traps = 50_000_000;
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            clock_reads.get(),
            1,
            "usize::MAX max_traps must perform 0 new clock reads"
        );
        assert_eq!(
            window_reads.get(),
            1,
            "usize::MAX max_traps must perform 0 new window reads"
        );

        // Now test signal progress independently resets budget floor without reading clock
        job.state.max_traps = 1000;
        job.traps = 2000; // traps_since_signal would be 2000 - 1001 = 999 <= 1000
        // Simulate a new signal progress event by modifying seen_signal_progress
        job.seen_signal_progress = signal_progress_count().wrapping_sub(1);
        let decision = job.step_trap_watchdog(clock, window);
        assert_eq!(decision, TrapWatchdog::KeepRunning);
        assert_eq!(
            job.budget_floor, 2000,
            "signal progress must update budget floor to traps"
        );
        assert_eq!(job.seen_signal_progress, signal_progress_count());
        assert_eq!(
            clock_reads.get(),
            1,
            "signal progress reset must not require clock read if delta <= max_traps"
        );

        // Now test Trip condition: traps above threshold and elapsed >= max_wall
        job.traps = 3500; // delta = 3500 - 2000 = 1500 > 1000
        let trip_clock = |_last: &Instant| {
            clock_reads.set(clock_reads.get() + 1);
            Duration::from_secs(35)
        };
        let decision = job.step_trap_watchdog(trip_clock, window);
        assert_eq!(decision, TrapWatchdog::Trip);
        assert_eq!(clock_reads.get(), 2);
        assert_eq!(window_reads.get(), 2);
    }

    #[test]
    fn hvpatch_child_output_writer_drains_payload_larger_than_a_pipe() {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let payload: Vec<u8> = (0..(256 * 1024)).map(|index| (index % 251) as u8).collect();
        let reader = std::thread::spawn(move || {
            let mut output = Vec::new();
            let mut buffer = [0_u8; 8192];
            loop {
                let read = unsafe { libc::read(fds[0], buffer.as_mut_ptr().cast(), buffer.len()) };
                if read > 0 {
                    output.extend_from_slice(&buffer[..read as usize]);
                } else {
                    break;
                }
            }
            unsafe { libc::close(fds[0]) };
            output
        });
        write_hvpatch_child_output(fds[1], &payload).expect("complete pipe write");
        unsafe { libc::close(fds[1]) };
        assert_eq!(reader.join().expect("pipe reader"), payload);
    }

    #[test]
    fn post_close_exec_failures_reach_production_poll_as_typed_authority() {
        let source = include_str!("binding.rs");
        let exec_source = include_str!("exec.rs");

        assert!(
            exec_source.contains("enum ProductionHvpatchPollError"),
            "production polling must distinguish ordinary errors from exact post-close exec errors"
        );
        assert!(
            (source.contains("ProductionHvpatchPollError::Exec")
                || exec_source.contains("ProductionHvpatchPollError::Exec")),
            "the production wrapper must consume the typed exec-terminal error arm"
        );
        assert!(
            exec_source.contains("struct ExecTerminalFailure"),
            "fallible prepared-drain and suffix operations must return the retained handoff"
        );
        assert!(
            exec_source.contains("struct FinishedPreparedExecve"),
            "the handoff must remain live through fallible post-suffix publication"
        );
    }

    #[test]
    fn persistent_terminal_commit_clears_child_tid_and_wakes_joiner() {
        let owner = ThreadId::synthetic_for_tests(70_302);
        let clear_address = 0x2_000;
        let registry = ThreadRegistry::new(owner);
        registry.set_clear_child_tid(owner, clear_address);
        let futex = FutexTable::new();
        let wait = futex.prepare_wait(clear_address);
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_count = Arc::clone(&wakes);
        let enrollment = futex.subscribe_generation(
            wait,
            Arc::new(move |_| {
                wake_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        let mut memory = carrick_kernel::dispatch::LinearMemory::new(
            clear_address,
            owner.raw().to_le_bytes().to_vec(),
        );

        let clear = registry.claim_clear_child_tid(owner).unwrap();
        threads::retire_with_child_tid_clear(
            &mut memory,
            &clear,
            || Ok::<(), ()>(()),
            || {
                futex.wake(clear_address, 1);
            },
        )
        .unwrap()
        .unwrap();
        clear.settle();

        assert_eq!(
            memory.read_bytes(clear_address, std::mem::size_of::<i32>()),
            Ok(0_i32.to_le_bytes().to_vec())
        );
        assert_eq!(wakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(enrollment);
    }

    /// The production thread-clone path must park a `Deferred` enrollment
    /// on the gate's change epoch rather than lower it to `EAGAIN`.
    /// A process exit retires its MM edge; that is an owner-set edit and
    /// must be admitted against a sibling's exec reservation exactly as a
    /// shared fork is — before the topology lock, and long before the
    /// kernel exit publication after which a refusal is only an abort.
    #[track_caller]
    fn expect_test<T>(opt: Option<T>, msg: &str) -> T {
        assert!(opt.is_some(), "{msg}");
        match opt {
            Some(val) => val,
            None => unreachable!(),
        }
    }

    #[test]
    fn process_exit_admits_its_retirement_against_exec_reservations() {
        let source = include_str!("binding.rs");
        let finalize = expect_test(
            expect_test(
                source
                    .split("fn finalize_persistent_process_terminal(")
                    .nth(1),
                "finalize_persistent_process_terminal missing from binding.rs",
            )
            .split("\n    fn ")
            .next(),
            "finalize_persistent_process_terminal body missing from binding.rs",
        );
        let hold_at = finalize
            .find(".hold_owner_set_edit(terminal_context.task().key())")
            .expect("exit admits its owner-set edit");
        let topology_at = finalize
            .find("mm_mutation::terminal_process_transaction()")
            .expect("exit takes the terminal mm transaction guard");
        assert!(
            !finalize.contains("acquire_mm_stage1_authority("),
            "exit must not elect a stage-1 pause: sibling executors are beyond kicking after exit_group"
        );
        let publish_at = finalize
            .find("graph_exit.retire_notifying(")
            .expect("exit publishes into the kernel graph");
        let retire_at = finalize
            .find(".begin_address_space_retirement(")
            .expect("exit retires its MM edge");
        assert!(
            hold_at < topology_at,
            "admission precedes the mm transaction guard"
        );
        assert!(
            hold_at < publish_at,
            "admission precedes kernel publication"
        );
        assert!(finalize.contains("TerminalRetireSubscription::ExecSettlement"));
        assert!(finalize.contains(".subscribe_exec_settlement("));
        assert!(!finalize.contains("try_acquire_topology_lock("));
        // The final release follows the retirement.
        let release_at = finalize
            .rfind("drop(owner_set_edit);")
            .expect("the hold is released explicitly after retirement");
        assert!(retire_at < release_at);
    }

    #[test]
    fn deferred_thread_clone_parks_on_the_admission_epoch() {
        let source = include_str!("binding.rs");
        let spawn = expect_test(
            expect_test(
                source
                    .split("fn spawn_persistent_hvpatch_clone_thread")
                    .nth(1),
                "spawn_persistent_hvpatch_clone_thread missing from binding.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "spawn_persistent_hvpatch_clone_thread body missing from binding.rs",
        );
        let deferred_at = spawn
            .find("CloneEnrollment::Deferred { observed_epoch }")
            .expect("thread clone handles a deferred enrollment");
        let refused_at = spawn
            .find("CloneEnrollment::Refused")
            .expect("thread clone handles a refused enrollment");
        let eagain_at = spawn
            .find("thread clone admission refused; clone(2) = EAGAIN")
            .expect("refusal is the only EAGAIN");
        assert!(deferred_at < refused_at && refused_at < eagain_at);
        assert!(spawn[deferred_at..refused_at].contains("CloneRetrySubscription::Admission"));
        assert!(spawn[deferred_at..refused_at].contains("clone_admission.subscribe_change("));
        assert!(!spawn[deferred_at..refused_at].contains("LINUX_EAGAIN"));
    }

    #[test]
    fn fork_barrier_raise_uses_durable_threads_when_sibling_owns_no_executor() {
        let (process, root) = crate::hvpatch::process_context_for_tests(70_100);
        let plan = carrick_kernel::kernel::ClonePlan::from_flags(
            carrick_abi::LinuxCloneFlags::THREAD
                | carrick_abi::LinuxCloneFlags::SIGHAND
                | carrick_abi::LinuxCloneFlags::VM,
        )
        .unwrap();
        let sibling = process
            .kernel_graph()
            .reserve_thread_clone(&root, plan, None)
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(70_101))
            .unwrap()
            .commit()
            .unwrap()
            .start_thread()
            .unwrap()
            .into_context();
        let dispatcher = SyscallDispatcher::new();
        dispatcher.bind_hvpatch_process(Arc::new(process));
        let runtime = KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            None,
            None,
        );
        assert_eq!(runtime.dispatcher.mm_occupancy_probe()(), 0);
        assert_eq!(root.task().threads().len(), 2);
        assert_eq!(sibling.task().key(), root.task().key());
        assert!(
            include_str!("quiesce.rs")
                .contains("fork_barrier_participants(parent_context.thread().key())")
        );
    }

    #[test]
    fn persistent_exec_drain_retains_leader_result_until_exact_completion() {
        let (_process, context) = crate::hvpatch::process_context_for_tests(70_102);
        let directory = HvpatchRuntimeDirectory::default();
        let (scheduler, _) = directory.continuation_services(context.kernel());
        let handles = VcpuThreadRegistry::default();
        let leader_result = HvpatchLoopResult::pending();
        let leader_completion = continuation::LogicalJobCompletion::pending();
        let exec_result = HvpatchLoopResult::pending();
        let exec_completion = continuation::LogicalJobCompletion::pending();
        let leader_settlement = HvpatchExternalTerminalSettlement::new(
            leader_result.clone(),
            leader_completion.clone(),
        );
        let exec_settlement =
            HvpatchExternalTerminalSettlement::new(exec_result, exec_completion.clone());

        enroll_persistent_process_member(&handles, &leader_settlement);
        enroll_persistent_process_member(&handles, &exec_settlement);
        let drain = continuation::ProcessDrain::for_scheduler(
            context.thread().key(),
            &scheduler,
            exec_completion.id(),
            handles.completions(),
        );
        assert!(!drain.is_ready(), "exec must wait for the suspended leader");

        leader_settlement
            .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
            .unwrap();
        assert!(drain.is_ready());
        let (published, _) = finish_persistent_process_handles(&handles, &exec_completion)
            .expect("drain exact leader result without synthesizing one");
        assert_eq!(published, 0, "the leader settled its own job");
    }

    /// A task stopped by a stage-1 COW fault in EL1 (`ResumeEl1`) is
    /// re-entered before ANY host boundary work: every pre-run step that can
    /// suspend, unload or redirect the thread (admission, control quanta,
    /// quiesce and job-control suspension, kernel-wake signals) sits behind
    /// the suspended-EL1 guard. One of them unloading the thread left EL1's
    /// zone record on-CPU, and the reload died "EL1 zone slot N still held
    /// threads when a task was loaded on it" (c21: cpython-subprocess and
    /// memflagmatrix under load).
    #[test]
    fn a_suspended_el1_operation_is_reentered_before_host_boundary_work() {
        let source = include_str!("binding.rs");
        let poll = source
            .split("fn poll_with_engine(")
            .nth(1)
            .and_then(|tail| tail.split("\n    fn poll_with_engine_typed(").next())
            .expect("production job poll");
        let guard = poll
            .find("if !engine.el1_operation_suspended() {")
            .expect("suspended-EL1 guard");
        let run = poll.find("let next = zone::run_guest(").expect("guest run");
        for step in [
            "guest_execution.is_none()",
            "control_quantum()",
            "suspend_for_process_quiesce(engine, control)",
            "suspend_for_job_control(engine, control)",
            "acknowledge_kernel_wake_debt",
        ] {
            let at = poll.find(step).unwrap_or_else(|| panic!("{step} present"));
            assert!(
                guard < at && at < run,
                "{step} runs before the guard or after the run"
            );
        }
        let guarded = &poll[guard..run];
        let end = guarded
            .find("\n        }\n        self.state\n            .publish_thread_run_state(")
            .expect("the guard closes before the guest run");
        for step in [
            "suspend_for_process_quiesce(",
            "acknowledge_kernel_wake_debt",
        ] {
            assert!(guarded[..end].contains(step), "{step} is inside the guard");
        }
    }

    #[test]
    fn persistent_worker_drain_never_waits_for_a_removed_logical_job() {
        let source = include_str!("binding.rs");
        let threads_source = include_str!("threads.rs");
        let finish = threads_source
            .split("fn finish_completed(")
            .nth(1)
            .and_then(|tail| tail.split("fn enroll_persistent_process_member").next())
            .expect("persistent handle settlement body");
        assert!(
            !finish.contains("result.wait()"),
            "an executor worker must externally settle a removed persistent job, never wait"
        );
        let poll = source
            .split("fn poll_with_engine(")
            .nth(1)
            .and_then(|tail| {
                tail.split("impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopPoll")
                    .next()
            })
            .expect("production job poll");
        assert!(
            poll.find("terminal_settlement.is_published()").unwrap()
                < poll.find("guest_execution.is_none()").unwrap(),
            "a late queued poll must observe external terminal settlement before re-entry"
        );
        let publication = source
            .split("fn publish_terminal_result(&mut self)")
            .nth(1)
            .and_then(|tail| tail.split("fn suspend(").next())
            .expect("production terminal result publication");
        assert!(
            publication.contains("publish_terminal(self.terminal_result.take())"),
            "scheduler terminal settlement must consume the typed role/result pair"
        );
        assert!(
            source.contains("ProcessExitClaim::Owner => {")
                && source.contains("arm_process_owner()"),
            "the exact terminal CAS winner must arm owner-result authority"
        );
    }

    #[test]
    fn production_registration_keeps_occupancy_before_registry_publication() {
        let source = include_str!("binding.rs");
        let poll = source.split("fn poll_with_engine(").nth(1).unwrap();
        assert!(
            poll.find("enter_mm_executor_then_register").unwrap()
                < poll.find("subscribe_register_vcpu").unwrap()
        );
    }

    #[test]
    fn registration_wait_is_sidecar_not_hvpatch_phase() {
        let source = include_str!("binding.rs");
        let job = source
            .split("struct ProductionHvpatchLoopJob")
            .nth(1)
            .unwrap();
        assert!(
            job.contains("registration_wait: Option<carrick_hal::VcpuLeaseChangeSubscription>")
        );
        let phases = source
            .split("enum HvpatchProductionPhase")
            .nth(1)
            .unwrap()
            .split("impl HvpatchProductionPhase")
            .next()
            .unwrap();
        assert!(!phases.contains("RegistrationWait"));
    }

    #[test]
    fn production_registration_has_no_barrier_precheck_or_phase_replacement() {
        let source = include_str!("binding.rs");
        let poll = source
            .split("fn poll_with_engine(")
            .nth(1)
            .expect("production poll body");
        let registration = poll
            .split("if self.state.guest_execution.is_none()")
            .nth(1)
            .expect("registration admission block")
            .split("// The task is loaded on this vCPU:")
            .next()
            .expect("bounded registration admission block");
        assert!(registration.contains("enter_mm_executor_then_register"));
        assert!(!registration.contains("is_quiescing"));
        assert!(!registration.contains("try_begin_fork"));
        assert!(!registration.contains("self.phase ="));
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn registration_test_exec_work() -> carrick_kernel::kernel::control::ExecWork {
        use carrick_kernel::kernel::control::{
            CarrierExecAdmission, ControlNonce, ControlTaskKey, ExecAttach, ExecCapability,
            ExecRequest, ExecRuntime, ExecStatus,
        };

        let runtime = ExecRuntime::new(1);
        let capability = ExecCapability::from(ControlNonce::fresh().expect("control nonce"));
        let submit = runtime.clone();
        let request = ExecRequest {
            argv: vec!["/bin/true".to_owned()],
            env: Vec::new(),
            workdir: None,
            user: None,
            tty: false,
            attach: ExecAttach::Capture,
        };
        let submitter = std::thread::spawn(move || submit.admit(capability, request));
        while runtime.query(capability) != ExecStatus::Pending {
            std::thread::yield_now();
        }
        let mut work = loop {
            if let Some(work) = runtime.try_take() {
                break work;
            }
            std::thread::yield_now();
        };
        assert!(work.begin_publication());
        assert!(work.admit(ControlTaskKey {
            pid: 70_204,
            serial: 1,
        }));
        assert_eq!(submitter.join().expect("exec submitter"), Ok(capability));
        work
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn registration_test_retry_phase(
        external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
    ) -> HvpatchProductionPhase {
        HvpatchProductionPhase::RetryProcessFork {
            frame: None,
            request: quiesce::ForkRequest {
                flags: 0,
                pidfd_out: None,
                clone_parent: false,
                parent_tid_addr: None,
                child_tid_addr: None,
                exit_signal: 0,
                child_stack: 0,
                vfork: None,
            },
            coordinator: None,
            external_exec,
            deferred_resume_blocked: None,
            _subscription: quiesce::ProcessForkRetrySubscription::Reservation {
                _subscription: None,
            },
        }
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn fork_owner_registration_ignores_raised_barrier_and_preserves_phase() {
        let registry = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let dispatcher = SyscallDispatcher::new();
        let slot = carrick_kernel::kernel::HostExecutionSlot::allocate().unwrap();
        let owner = ThreadId::synthetic_for_tests(70_203);
        let barrier = Arc::new(crate::fork_quiesce::QuiesceBarrier::new());
        assert!(barrier.try_begin_fork());
        barrier.set_quiescing();
        let phase = registration_test_retry_phase(None);
        let freeze = match registry.subscribe_lease_drain(owner, Arc::new(|| {})) {
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(guard) => guard,
            _ => panic!("owner must freeze an empty sibling lease set"),
        };
        let owner_in_guest = carrick_hal::InGuestFlag::for_guest_thread();

        let (participation, enrollment) =
            carrick_kernel::dispatch::carrier_loop::enter_mm_executor_then_register(
                &dispatcher,
                None,
                registry.clone(),
                owner,
                slot.slot(),
                || {
                    registry.subscribe_register(
                        owner,
                        registration_test_handle(),
                        &owner_in_guest,
                        Arc::new(|| {}),
                    )
                },
            )
            .expect("owner participation");

        assert!(matches!(
            enrollment,
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
        assert!(matches!(
            phase,
            HvpatchProductionPhase::RetryProcessFork { .. }
        ));
        assert!(barrier.is_quiescing());
        registry.unregister(owner);
        drop(participation);
        barrier.end_quiesce();
        barrier.end_fork();
        drop(freeze);
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn registration_thaw_wakes_external_exec_control_quantum() {
        let (_process, context) = crate::hvpatch::process_context_for_tests(70_204);
        context
            .thread()
            .publish_initial_task_state(executor::tests::task_state(&context, 204))
            .expect("publish test task state");
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        scheduler
            .make_runnable(context.thread().key())
            .expect("queue test thread");
        let registry = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let owner = ThreadId::synthetic_for_tests(70_205);
        let waiter = ThreadId::synthetic_for_tests(70_204);
        let freeze = match registry.subscribe_lease_drain(owner, Arc::new(|| {})) {
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(guard) => guard,
            _ => panic!("owner must freeze an empty sibling lease set"),
        };
        let mut phase = registration_test_retry_phase(Some(registration_test_exec_work()));
        let wake_mode = registration_wake_uses_control(&phase, false);
        let wake_registration =
            registration_wake_callback(Arc::clone(&scheduler), context.thread().key(), wake_mode);
        let waiter_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        let attempt = registry.subscribe_register(
            waiter,
            registration_test_handle(),
            &waiter_in_guest,
            wake_registration,
        );
        assert!(matches!(
            &attempt,
            carrick_hal::VcpuRegistrationEnrollment::Waiting { .. }
        ));
        assert!(
            context
                .thread()
                .scheduler_control_quantum(context.thread().key())
                .expect("inspect control quantum")
                .is_none()
        );

        phase = HvpatchProductionPhase::Resident;
        assert!(matches!(phase, HvpatchProductionPhase::Resident));
        drop(freeze);

        assert!(
            context
                .thread()
                .scheduler_control_quantum(context.thread().key())
                .expect("registration thaw control quantum")
                .is_some()
        );
        assert_eq!(scheduler.queued_len(), 1);
        drop(attempt);
    }

    #[test]
    fn registration_thaw_wakes_pending_control_quantum_before_phase_transition() {
        let (_process, context) = crate::hvpatch::process_context_for_tests(70_206);
        context
            .thread()
            .publish_initial_task_state(executor::tests::task_state(&context, 206))
            .expect("publish test task state");
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        scheduler
            .make_runnable(context.thread().key())
            .expect("queue test thread");
        scheduler
            .wake_control(context.thread().key())
            .expect("publish pending scheduler control quantum");
        let pending_control_quantum = context
            .thread()
            .scheduler_control_quantum(context.thread().key())
            .expect("inspect pending control quantum")
            .is_some();
        let phase = HvpatchProductionPhase::Resident;
        let wake_mode = registration_wake_uses_control(&phase, pending_control_quantum);
        let wake_registration =
            registration_wake_callback(Arc::clone(&scheduler), context.thread().key(), wake_mode);
        let registry = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let owner = ThreadId::synthetic_for_tests(70_207);
        let waiter = ThreadId::synthetic_for_tests(70_206);
        let freeze = match registry.subscribe_lease_drain(owner, Arc::new(|| {})) {
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(guard) => guard,
            _ => panic!("owner must freeze an empty sibling lease set"),
        };
        let waiter_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        let attempt = registry.subscribe_register(
            waiter,
            registration_test_handle(),
            &waiter_in_guest,
            wake_registration,
        );
        assert!(matches!(
            &attempt,
            carrick_hal::VcpuRegistrationEnrollment::Waiting { .. }
        ));
        context
            .thread()
            .finish_scheduler_control_quantum(context.thread().key())
            .expect("simulate phase transition after captured wake mode");
        assert!(
            context
                .thread()
                .scheduler_control_quantum(context.thread().key())
                .expect("control quantum consumed for transition")
                .is_none()
        );

        drop(freeze);

        assert!(matches!(phase, HvpatchProductionPhase::Resident));
        assert!(
            context
                .thread()
                .scheduler_control_quantum(context.thread().key())
                .expect("registration thaw restores control quantum")
                .is_some()
        );
        assert_eq!(scheduler.queued_len(), 1);
        drop(attempt);
    }

    #[test]
    fn removed_persistent_job_is_settled_once_without_repoll_or_binding_cycle() {
        let (_process, context) = crate::hvpatch::process_context_for_tests(70_104);
        let task_state = executor::tests::task_state(&context, 104);
        let binding = executor::tests::hvpatch_test_binding(&context, &task_state, 104);
        let quantum_strong_before = Arc::strong_count(binding.quantum());
        let handles = VcpuThreadRegistry::default();
        let removed_result = HvpatchLoopResult::pending();
        let removed_completion = continuation::LogicalJobCompletion::pending();
        let removed = HvpatchExternalTerminalSettlement::new(
            removed_result.clone(),
            removed_completion.clone(),
        );
        let owner = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        enroll_persistent_process_member(&handles, &removed);
        enroll_persistent_process_member(&handles, &owner);
        assert_eq!(
            Arc::strong_count(binding.quantum()),
            quantum_strong_before,
            "process-member retention must not point back to binding/quantum/job"
        );

        let (published, _) = finish_persistent_process_handles(&handles, &owner.completion())
            .expect("removed Kernel thread settles without a job repoll");
        assert_eq!(published, 1);
        // The owner (the surviving job) stays enrolled for the process's next
        // drain; only the removed member is consumed.
        assert_eq!(handles.len(), 1);
        assert_eq!(
            handles.completions()[0].id(),
            owner.completion().id(),
            "the drain must keep the surviving job's own handle"
        );
        assert!(removed.result_is_ready());
        assert!(removed_completion.is_finished());
        assert!(matches!(
            removed_result.wait(),
            Ok(VcpuLoopOutcome::ThreadDone)
        ));
        assert!(
            !removed
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .unwrap(),
            "external result authority is one-shot"
        );
        assert!(
            !owner.is_published(),
            "the exact current owner retains its separate outcome authority"
        );

        let consumed_result = HvpatchLoopResult::pending();
        let consumed = HvpatchExternalTerminalSettlement::new(
            consumed_result.clone(),
            continuation::LogicalJobCompletion::pending(),
        );
        consumed
            .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
            .unwrap();
        assert!(matches!(
            consumed_result.wait(),
            Ok(VcpuLoopOutcome::ThreadDone)
        ));
        let consumed_handles = VcpuThreadRegistry::default();
        enroll_persistent_process_member(&consumed_handles, &consumed);
        enroll_persistent_process_member(&consumed_handles, &owner);
        let (published, _) =
            finish_persistent_process_handles(&consumed_handles, &owner.completion())
                .expect("already-consumed result retains durable settlement proof");
        assert_eq!(
            published, 0,
            "an already-consumed member is not republished"
        );
    }

    #[test]
    fn terminal_physical_retirement_includes_a_sole_current_member() {
        let handles = VcpuThreadRegistry::default();
        let current = continuation::LogicalJobCompletion::pending();

        let (published, completions) =
            finish_persistent_process_handles(&handles, &current).unwrap();

        assert_eq!(published, 0);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].id(), current.id());

        let current_settlement =
            HvpatchExternalTerminalSettlement::new(HvpatchLoopResult::pending(), current.clone());
        let sibling_completion = continuation::LogicalJobCompletion::pending();
        let sibling_settlement = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            sibling_completion.clone(),
        );
        enroll_persistent_process_member(&handles, &current_settlement);
        enroll_persistent_process_member(&handles, &sibling_settlement);

        let (published, completions) =
            finish_persistent_process_handles(&handles, &current).unwrap();
        assert_eq!(published, 1);
        assert_eq!(
            completions
                .iter()
                .filter(|completion| completion.id() == current.id())
                .count(),
            1,
            "the terminal owner must occur exactly once even when still enrolled"
        );
        assert!(
            completions
                .iter()
                .any(|completion| completion.id() == sibling_completion.id()),
            "every sibling physical completion must remain in the receipt"
        );
    }

    #[test]
    fn missing_terminal_publication_fails_but_an_externally_settled_sibling_stays_thread_done() {
        assert!(matches!(
            terminal_result_for_publication(None, HvpatchTerminalSettlementRole::Member),
            Err(RuntimeError::CarrierFailed(_))
        ));
        assert!(matches!(
            terminal_result_for_publication(None, HvpatchTerminalSettlementRole::ProcessOwner),
            Err(RuntimeError::Configuration(_))
        ));
        assert!(matches!(
            terminal_result_for_publication(
                Some(Ok(VcpuLoopOutcome::ThreadDone)),
                HvpatchTerminalSettlementRole::ProcessOwner
            ),
            Ok(VcpuLoopOutcome::ThreadDone)
        ));

        let member_result = HvpatchLoopResult::pending();
        let member_completion = continuation::LogicalJobCompletion::pending();
        let member = HvpatchExternalTerminalSettlement::new(
            member_result.clone(),
            member_completion.clone(),
        );
        assert!(
            member
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .unwrap()
        );
        assert!(
            !member.publish_terminal(None),
            "the executor callback must not replace an exact external sibling settlement"
        );
        assert!(member_completion.is_finished());
        assert!(matches!(
            member_result.wait(),
            Ok(VcpuLoopOutcome::ThreadDone)
        ));

        let owner_result = HvpatchLoopResult::pending();
        let owner_completion = continuation::LogicalJobCompletion::pending();
        let owner =
            HvpatchExternalTerminalSettlement::new(owner_result.clone(), owner_completion.clone());
        owner.arm_process_owner().unwrap();
        assert!(owner.publish_terminal(None));
        assert!(owner_completion.is_finished());
        assert!(matches!(
            owner_result.wait(),
            Err(RuntimeError::Configuration(_))
        ));
    }

    #[test]
    fn serial_host_vfork_resume_restores_parent_identity_and_returns_child_pid() {
        use carrick_kernel::kernel::continuation::{
            BlockedContinuation, ContinuationCapture, RestartClass,
        };
        use std::sync::atomic::AtomicBool;

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (runtime, scheduler, kernel, parent, process, _) =
            test_carrier_graph_with_dispatcher!(72_887, SyscallDispatcher::new());
        parent
            .thread()
            .set_affinity(carrick_hal::CpuAffinity::all(1));
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let running = scheduler.try_take(&registration).unwrap().unwrap();
        let (child, wait) = parent
            .kernel()
            .reserve_fork(
                &parent,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::VM | carrick_abi::LinuxCloneFlags::VFORK,
                )
                .unwrap(),
                "vfork release witness".to_owned(),
                None,
            )
            .unwrap()
            .prepare_reference(ThreadId::synthetic_for_tests(72_888))
            .unwrap()
            .commit()
            .unwrap()
            .into_parts()
            .unwrap();
        let parent = parent
            .task_binding()
            .capture(parent.thread().key().tid)
            .unwrap();
        let parent_pid = kernel.dispatcher.identity_snapshot(&parent).pid;
        let child_pid = kernel.dispatcher.identity_snapshot(&child).pid;
        assert_ne!(parent_pid, child_pid);
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(220),
            native_number: carrick_abi::NativeNr(220),
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            args: [
                (carrick_abi::LinuxCloneFlags::VM | carrick_abi::LinuxCloneFlags::VFORK).bits(),
                0,
                0,
                0,
                0,
                0,
            ],
        };
        let request = SyscallRequest::from_raw(frame);
        let continuation = BlockedContinuation::from_vfork_parent(
            ContinuationCapture::from_lease(
                &parent,
                running.lease(),
                request,
                RestartClass::RestartSyscall,
            )
            .unwrap(),
            child.task().key(),
            wait.unwrap(),
        )
        .unwrap();
        let wait_service = runtime.continuation_services(parent.kernel()).1;
        let enrolled = wait_service.prepare_registration(&continuation);
        scheduler
            .settle_blocked_continuation(running, continuation, enrolled)
            .unwrap();
        assert!(scheduler.try_take(&registration).unwrap().is_none());
        executor::tests::exit_vfork_child_cleanly(parent.kernel(), &child);
        let mut running = scheduler
            .try_take(&registration)
            .unwrap()
            .expect("child exit wakes vfork parent");

        let tid = parent.thread().registry_id();
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(parent.thread())),
            Some(process.pid()),
            parent.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            tid,
            VcpuThreadRegistry::default(),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(parent.retain_exact());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(parent.thread())),
                    state.kicker.clone(),
                    tid,
                    test_execution_slot(),
                )
                .unwrap(),
        );
        state.syscall_completion = SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
            PreparedSyscall {
                request,
                original_args: request.args,
            },
            parent.retain_exact(),
            None,
        ));
        let mut job = suffix_failure_test_job(
            &kernel,
            state,
            HvpatchProductionPhase::ResumeBlocked {
                frame,
                vfork_child_pid: Some(i32::try_from(child_pid).unwrap()),
            },
            None,
        );
        let want_parent_pid =
            crate::memory::LINUX_IDENTITY_PAGE_BASE + crate::memory::IDENTITY_OFF_PID;
        let mut engine = CrashCaptureTestEngine::default();
        engine
            .guest_memory
            .insert(want_parent_pid, child_pid.to_le_bytes().to_vec());
        let publish = |_, _| unreachable!();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &publish,
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
            exec_replacement: None,
        };
        let need_resched = AtomicBool::new(false);
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        assert!(matches!(
            job.poll_with_engine(&mut engine, &mut control).unwrap(),
            executor::ExecutorExit::Syscall
        ));
        assert_eq!(engine.completed_syscalls, [i64::from(child_pid)]);
        if carrick_kernel::syscall_shim_enabled() {
            assert_eq!(
                engine.guest_memory[&want_parent_pid],
                parent_pid.to_le_bytes(),
                "vfork parent identity must be restored on release"
            );
        }
        running
            .restore_lease(control.submission.take_execution_lease().unwrap())
            .unwrap();
        scheduler.settle_exited(running).unwrap();
        scheduler.unregister_executor(&registration).unwrap();
        scheduler.close();
    }

    #[test]
    fn persistent_exec_terminal_check_precedes_blocked_vfork_resume() {
        let source = include_str!("binding.rs");
        let poll = source
            .split("fn poll_with_engine(")
            .nth(1)
            .and_then(|tail| {
                tail.split("impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopPoll")
                    .next()
            })
            .expect("production poll body");
        let terminal = poll
            .find("thread_should_finish_for_exec_replacement")
            .expect("top-of-quantum exec terminal check");
        let phase = poll
            .find("let phase = std::mem::replace")
            .expect("phase dispatch");
        assert!(
            terminal < phase,
            "a forced vfork wake must exit before ResumeBlocked"
        );
        let registration = poll
            .find("enter_mm_executor_then_register(")
            .expect("execution registration admission");
        assert!(
            terminal < registration,
            "a draining sibling must finish before registration behind the terminal owner's freeze"
        );
    }

    #[test]
    fn persistent_terminal_transition_phases_are_not_aborted_by_process_exiting() {
        let context = alias_context(70_105);
        assert!(
            HvpatchProductionPhase::TerminalClaimRetry {
                terminal: PersistentTerminal::from_outcome(VcpuLoopOutcome::ThreadDone),
                context: context.retain_exact(),
                _subscription: None,
            }
            .is_terminal_transition()
        );
        assert!(
            HvpatchProductionPhase::TerminalProcessDrain {
                terminal: PersistentTerminal::from_outcome(VcpuLoopOutcome::ThreadDone),
                context: context.retain_exact(),
                drain: continuation::ProcessDrain::excluding(
                    continuation::LogicalJobCompletion::pending(),
                    Vec::new(),
                ),
            }
            .is_terminal_transition()
        );
        assert!(!HvpatchProductionPhase::Resident.is_terminal_transition());
        assert!(!HvpatchProductionPhase::RetryThreadExit { code: 0 }.is_terminal_transition());
        assert!(
            !HvpatchProductionPhase::ResumeBlocked {
                frame: carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: carrick_abi::CanonicalNr(0),
                    args: [0; 6],
                    guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    native_number: carrick_abi::NativeNr(0),
                },
                vfork_child_pid: None,
            }
            .is_terminal_transition()
        );
    }

    fn deferred_frame() -> carrick_hal::RawSyscall {
        carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(101),
            args: [1, 2, 3, 4, 5, 6],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(202),
        }
    }

    fn assert_deferred_resume_exact(
        phase: &HvpatchProductionPhase,
        expected_frame: carrick_hal::RawSyscall,
        expected_vfork_child: Option<i32>,
    ) {
        let HvpatchProductionPhase::ResumeBlocked {
            frame,
            vfork_child_pid,
        } = phase
        else {
            panic!("deferred phase was not restored to ResumeBlocked");
        };
        assert_eq!(*frame, expected_frame);
        assert_eq!(*vfork_child_pid, expected_vfork_child);
    }

    #[test]
    fn control_exec_complete_restores_exact_blocked_frame_and_vfork_identity() {
        let frame = deferred_frame();
        let original = HvpatchProductionPhase::ResumeBlocked {
            frame,
            vfork_child_pid: Some(70_106),
        };
        let deferred = DeferredResumeBlocked::capture(
            &original,
            Some(carrick_kernel::kernel::objects::BlockedReason::HostWait),
        )
        .expect("capture ResumeBlocked");
        let mut after_peer_publication = HvpatchProductionPhase::Resident;
        deferred.restore(&mut after_peer_publication);
        assert_deferred_resume_exact(&after_peer_publication, frame, Some(70_106));
    }

    #[test]
    fn control_exec_retry_carries_exact_blocked_frame_and_vfork_identity() {
        fn carry_retry_token(token: DeferredResumeBlocked) -> Option<DeferredResumeBlocked> {
            Some(token)
        }

        let frame = deferred_frame();
        let original = HvpatchProductionPhase::ResumeBlocked {
            frame,
            vfork_child_pid: Some(70_107),
        };
        let retry_token = carry_retry_token(
            DeferredResumeBlocked::capture(
                &original,
                Some(carrick_kernel::kernel::objects::BlockedReason::HostWait),
            )
            .expect("capture ResumeBlocked"),
        );
        let mut after_retry = HvpatchProductionPhase::Resident;
        retry_token
            .expect("RetryProcessFork carries deferred token")
            .restore(&mut after_retry);
        assert_deferred_resume_exact(&after_retry, frame, Some(70_107));
    }

    #[test]
    fn control_exec_completion_clear_then_rechecks_coalesced_queue() {
        let source = include_str!("binding.rs");
        let finish = source
            .split_once("fn finish_control_quantum(")
            .expect("control completion helper")
            .1
            .split_once("fn begin_control_exec_fork(")
            .expect("end control completion helper")
            .0;
        let clear = finish
            .find("finish_scheduler_control_quantum")
            .expect("atomically clear current marker");
        let recheck = finish
            .find("try_take_control_exec")
            .expect("recheck queued work");
        let restore = finish
            .find("restore_scheduler_control_quantum")
            .expect("restore displaced continuation for next work");
        let continue_work = finish
            .find("begin_control_exec_fork")
            .expect("service next work in same root quantum");
        assert!(clear < recheck && recheck < restore && restore < continue_work);
    }

    #[test]
    fn persistent_exec_stop_control_wakes_unreleased_vfork_parent_without_guest_readiness() {
        let (process, root) = crate::hvpatch::process_context_for_tests(70_103);
        let plan = carrick_kernel::kernel::ClonePlan::from_flags(
            carrick_abi::LinuxCloneFlags::THREAD
                | carrick_abi::LinuxCloneFlags::SIGHAND
                | carrick_abi::LinuxCloneFlags::VM,
        )
        .expect("thread clone plan");
        let sibling_tid = ThreadId::synthetic_for_tests(70_104);
        let sibling = process
            .kernel_graph()
            .reserve_thread_clone(&root, plan, None)
            .expect("reserve sibling")
            .prepare(sibling_tid)
            .expect("prepare sibling")
            .commit()
            .expect("publish sibling")
            .start_thread()
            .expect("start sibling")
            .into_context();
        let root_state = executor::tests::task_state(&root, 710);
        let sibling_state = executor::tests::task_state(&sibling, 711);
        root.thread()
            .publish_initial_task_state(root_state)
            .expect("publish root state");
        sibling
            .thread()
            .publish_initial_task_state(sibling_state)
            .expect("publish sibling state");
        let executor = carrick_kernel::kernel::objects::ExecutorId::for_transitional_thread(
            ThreadId::synthetic_for_tests(71),
        )
        .expect("test executor");
        let lease = root
            .thread()
            .claim_runnable(executor)
            .expect("claim leader");
        let published = process
            .kernel_graph()
            .reserve_fork(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::VFORK | carrick_abi::LinuxCloneFlags::VM,
                )
                .expect("vfork plan"),
                "persistent exec-stop vfork parent".to_owned(),
                None,
            )
            .expect("reserve vfork")
            .prepare_reference(ThreadId::synthetic_for_tests(70_105))
            .expect("prepare vfork child")
            .commit()
            .expect("publish vfork child");
        let (vfork_child, vfork_wait) = published.into_parts().expect("start vfork child");
        let current = root
            .task_binding()
            .capture(root.thread().key().tid)
            .expect("recapture vfork parent");
        let continuation =
            carrick_kernel::kernel::continuation::BlockedContinuation::from_vfork_parent(
                carrick_kernel::kernel::continuation::ContinuationCapture::from_lease(
                    &current,
                    &lease,
                    SyscallRequest::new(220, crate::compat::SyscallArgs([0; 6])),
                    carrick_kernel::kernel::continuation::RestartClass::RestartSyscall,
                )
                .expect("capture vfork parent"),
                vfork_child.task().key(),
                vfork_wait.expect("vfork parent wait"),
            )
            .expect("construct vfork parent continuation");
        root.thread()
            .scheduler_park_continuation_from_executor(
                lease,
                carrick_kernel::kernel::objects::BlockedReason::ChildState,
                continuation,
            )
            .map_err(|(error, _)| error)
            .expect("block vfork leader");
        let directory = HvpatchRuntimeDirectory::default();
        let (scheduler, _) = directory.continuation_services(root.kernel());

        threads::wake_removed_persistent_sibling_threads(
            &sibling,
            &scheduler,
            &[ThreadId::synthetic_for_tests(root.thread().key().tid.raw())],
        )
        .expect("wake exact removed leader");

        assert!(matches!(
            root.thread().execution_state(),
            carrick_kernel::kernel::objects::ThreadExecutionState::Runnable { .. }
        ));
        assert_eq!(scheduler.queued_len(), 1);
        let claimed = root
            .thread()
            .claim_runnable(executor)
            .expect("claim control-woken vfork parent");
        assert!(
            claimed
                .blocked_continuation()
                .expect("preserved vfork continuation")
                .ready_event()
                .is_err(),
            "terminal control wake must not manufacture guest vfork readiness",
        );
        root.thread()
            .exit_from_executor(claimed)
            .expect("retire control-woken vfork parent");
    }

    #[test]
    fn serial_host_service_outcome_routes_owner_memory_actions_and_refuses_progress_overflow() {
        use carrick_el1_abi::{
            Aarch64ParkedContext, EL1_MM_PORTAL_OFFSET, El1MmHandle, MmPortalSlots,
            PortalGrantWindow, PortalOwnerWait, PortalWaitCause, ReservationMm,
        };
        use carrick_guest_mem::{
            MemoryError, MemorySupplyRequest, OwnedMemoryWait, PhysicalMemoryWait,
        };
        use carrick_sched_core::spaces::notification::SpaceWaitCause;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct NoWait;

        impl carrick_sched_core::LockWait<Aarch64ParkedContext> for NoWait {
            fn wait(&self, _attempt: u32) -> bool {
                false
            }
        }

        #[derive(Debug)]
        struct PendingPhysical;

        impl PhysicalMemoryWait for PendingPhysical {
            fn is_ready(&self) -> bool {
                false
            }

            fn enroll(
                &self,
                _wake: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                (Box::new(()), false)
            }
        }

        #[derive(Clone, Copy)]
        enum Case {
            SupplyReady,
            SupplyOwnerWait,
            SupplyPhysicalWait,
            DirectOwnerWait,
            DirectPhysicalWait,
            ProgressOverflow,
        }

        let grant = MemorySupplyRequest::Grant(
            PortalGrantWindow::decode([1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0])
                .expect("valid test portal grant window"),
        );
        let physical = OwnedMemoryWait(Arc::new(PendingPhysical));

        let cases = [
            (Case::SupplyReady, 72_891),
            (Case::SupplyOwnerWait, 72_892),
            (Case::SupplyPhysicalWait, 72_893),
            (Case::DirectOwnerWait, 72_894),
            (Case::DirectPhysicalWait, 72_895),
            (Case::ProgressOverflow, 72_896),
        ];

        for (case, seed) in cases {
            let dispatcher = SyscallDispatcher::new();
            let (runtime, scheduler, kernel, root, process, generation) =
                test_carrier_graph_with_dispatcher!(seed, dispatcher);
            let registration = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .unwrap();
            let region = carrick_test_support::TestEl1Region::zeroed();
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().unwrap();
            // SAFETY: `region` is a complete zeroed TestEl1Region published for this scope.
            let slots = unsafe {
                &*((region.as_ptr() as usize + EL1_MM_PORTAL_OFFSET as usize)
                    as *const MmPortalSlots)
            };
            let carrier = NonZeroU64::MIN;
            assert!(slots.bind_carrier(carrier));
            let mm_raw = root.shared().mm().id().raw();
            let space_index = zone.spaces.publish_closed(mm_raw, 0x1000, 0x2000).unwrap();
            zone.spaces.open(space_index);
            let incarnation = NonZeroU64::MIN;
            let entry = zone.space_entry(NonZeroU64::new(mm_raw).unwrap()).unwrap();
            entry
                .admit_notifications(incarnation, &NoWait, &|_| {})
                .unwrap();
            assert!(zone.spaces.bind_selection(mm_raw));
            let revision = entry
                .notifications(incarnation)
                .unwrap()
                .observe(SpaceWaitCause::Selection)
                .revision();
            let mm = ReservationMm::new(mm_raw).unwrap();
            // SAFETY: `carrier`, `mm`, `incarnation`, and `revision` were just admitted above.
            let wait = unsafe {
                PortalOwnerWait::from_owner(
                    El1MmHandle::from_admitted_owner(carrier, mm, incarnation),
                    PortalWaitCause::Selection,
                    revision,
                )
            };
            crate::host_globals_tests::with_test_zone(zone, || {
                let tid = root.thread().registry_id();
                let registry = Arc::new(ThreadRegistry::new(tid));
                let futex = Arc::new(FutexTable::new());
                let kicker: Arc<dyn VcpuRegistry> =
                    Arc::new(carrick_hal::GenericVcpuRegistry::new());
                let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                    Arc::clone(&registry),
                    Arc::clone(&futex),
                    Arc::new(NoopPlatformFutex),
                    Arc::new(|_| Arc::new(NoopPlatformFutex)),
                    kernel.process_fork_barrier.clone(),
                    kernel.crash_capture.clone(),
                    Some(root.thread().clone()),
                    Some(process.pid()),
                    root.thread().key().tid,
                    kernel.fatal_signal.current_generation(),
                    tid,
                    VcpuThreadRegistry::default(),
                    kicker.clone(),
                    carrick_hal::InGuestFlag::for_guest_thread(),
                    1_000,
                );
                state.guest_execution = Some(
                    kernel
                        .dispatcher
                        .enter_mm_executor_for_thread(
                            Some(root.thread().clone()),
                            kicker,
                            tid,
                            test_execution_slot(),
                        )
                        .unwrap(),
                );
                state.zone_mm = Some(mm.raw());
                state.service_kernel_context = Some(root.retain_exact());

                let mut engine = CrashCaptureTestEngine {
                    exec_support: true,
                    ..Default::default()
                };
                engine.guest_memory.insert(0x2800, vec![0_u8; 8]);
                engine.guest_memory.insert(0x3000, b"WXYZ".to_vec());
                let reporter = carrick_kernel::compat::CompatReporter::default();
                let pipe_outcome = kernel
                    .dispatcher
                    .dispatch_threaded(
                        &root,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::PIPE2.raw(),
                            crate::compat::SyscallArgs([0x2800, 0, 0, 0, 0, 0]),
                        ),
                        &mut engine,
                        &reporter,
                        ThreadCtx::new(tid, &registry, &futex),
                    )
                    .unwrap();
                assert_eq!(pipe_outcome, DispatchOutcome::Returned { value: 0 });
                let pipe_fds = &engine.guest_memory[&0x2800];
                let rfd = i32::from_le_bytes(pipe_fds[0..4].try_into().unwrap()) as u64;
                let wfd = i32::from_le_bytes(pipe_fds[4..8].try_into().unwrap()) as u64;
                let write_outcome = kernel
                    .dispatcher
                    .dispatch_threaded(
                        &root,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::WRITE.raw(),
                            crate::compat::SyscallArgs([wfd, 0x3000, 4, 0, 0, 0]),
                        ),
                        &mut engine,
                        &reporter,
                        ThreadCtx::new(tid, &registry, &futex),
                    )
                    .unwrap();
                assert_eq!(write_outcome, DispatchOutcome::Returned { value: 4 });

                let frame = carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: carrick_abi::syscall::nr::READ,
                    args: [rfd, 0x2000, 21, 0, 0, 0],
                    guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::READ.raw()),
                };
                let request = SyscallRequest::from_raw(frame);
                state.syscall_completion =
                    SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                        PreparedSyscall {
                            request,
                            original_args: request.args,
                        },
                        root.retain_exact(),
                        None,
                    ));
                let task = executor::tests::task_state(&root, seed as u64);
                let binding = executor::tests::hvpatch_test_binding(&root, &task, seed as u64);
                let mut snapshot = task.cpu;
                let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut snapshot else {
                    unreachable!()
                };
                let cpu = Arc::make_mut(cpu);
                cpu.asid_generation = process.asid_generation();
                cpu.syscall_continuation =
                    Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                        sequence: 1,
                        state: 1,
                        trap_kind: 1,
                        response_action: 0,
                        flags: 0,
                        native_nr: carrick_abi::syscall::nr::READ.raw(),
                        args: frame.args,
                        x8: carrick_abi::syscall::nr::READ.raw(),
                        resume_pc: 0x4004,
                        spsr: 0,
                        fp: 0,
                        lr: 0,
                        sp: 0x430000,
                        esr: 0x15 << 26,
                        return_value: 0,
                        resume_x16: 0,
                        resume_x17: 0,
                    });
                engine.snapshot_cpu = Some(snapshot);

                let (initial_progress, outcome) = match case {
                    Case::SupplyReady => {
                        engine
                            .supply_memory_outcomes
                            .lock()
                            .unwrap()
                            .push_back(Ok(true));
                        (
                            10_u64,
                            DispatchOutcome::OwnerMemorySupply {
                                request: grant,
                                committed: 7,
                            },
                        )
                    }
                    Case::SupplyOwnerWait => {
                        engine
                            .supply_memory_outcomes
                            .lock()
                            .unwrap()
                            .push_back(Err(MemoryError::OwnerWait(wait)));
                        (
                            10_u64,
                            DispatchOutcome::OwnerMemorySupply {
                                request: grant,
                                committed: 5,
                            },
                        )
                    }
                    Case::SupplyPhysicalWait => {
                        engine
                            .supply_memory_outcomes
                            .lock()
                            .unwrap()
                            .push_back(Err(MemoryError::Physical(physical.clone())));
                        (
                            10_u64,
                            DispatchOutcome::OwnerMemorySupply {
                                request: grant,
                                committed: 3,
                            },
                        )
                    }
                    Case::DirectOwnerWait => (
                        10_u64,
                        DispatchOutcome::OwnerMemoryWait { wait, committed: 4 },
                    ),
                    Case::DirectPhysicalWait => (
                        10_u64,
                        DispatchOutcome::OwnerPhysicalWait {
                            wait: physical.clone(),
                            committed: 6,
                        },
                    ),
                    Case::ProgressOverflow => {
                        engine
                            .supply_memory_outcomes
                            .lock()
                            .unwrap()
                            .push_back(Ok(true));
                        (
                            u64::MAX - 2,
                            DispatchOutcome::OwnerMemorySupply {
                                request: grant,
                                committed: 10,
                            },
                        )
                    }
                };
                state.owner_read_progress = carrick_kernel::dispatch::OwnerReadProgress::new()
                    .checked_add(initial_progress)
                    .expect("initial progress");

                let mut job =
                    suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
                let mut running = scheduler.try_take(&registration).unwrap().unwrap();
                assert_eq!(running.generation(), generation);
                let need_resched = AtomicBool::new(false);
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                control.binding = Some(&binding);

                let routed = job.route_outcome(&mut engine, &mut control, frame, outcome);
                match case {
                    Case::SupplyReady => {
                        let exit = routed.expect("SupplyReady must succeed");
                        assert!(
                            matches!(exit, executor::ExecutorExit::Syscall),
                            "expected Syscall exit after SupplyReady, got {exit:?}"
                        );
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 1);
                        assert_eq!(engine.completed_syscalls, vec![21]);
                        assert_eq!(
                            engine.guest_memory.get(&0x2011).map(Vec::as_slice),
                            Some(b"WXYZ".as_slice())
                        );
                        assert_eq!(job.state.owner_read_progress.committed(), 0);
                    }
                    Case::SupplyOwnerWait => {
                        let exit = routed.expect("SupplyOwnerWait must park on owner");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone { .. }
                        ));
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 1);
                        assert_eq!(job.state.owner_read_progress.committed(), 15);
                    }
                    Case::SupplyPhysicalWait => {
                        let exit = routed.expect("SupplyPhysicalWait must park on physical");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait
                            )
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerPhysical(..)
                        ));
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 1);
                        assert_eq!(job.state.owner_read_progress.committed(), 13);
                    }
                    Case::DirectOwnerWait => {
                        let exit = routed.expect("DirectOwnerWait must park on owner");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone { .. }
                        ));
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 0);
                        assert_eq!(job.state.owner_read_progress.committed(), 14);
                    }
                    Case::DirectPhysicalWait => {
                        let exit = routed.expect("DirectPhysicalWait must park on physical");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait
                            )
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerPhysical(..)
                        ));
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 0);
                        assert_eq!(job.state.owner_read_progress.committed(), 16);
                    }
                    Case::ProgressOverflow => {
                        let err = routed.expect_err("progress overflow must fail closed");
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(RuntimeError::Configuration(ref msg))
                                    if msg == "owner read progress overflow"
                            ),
                            "unexpected overflow error: {err:?}"
                        );
                        assert_eq!(
                            engine.supply_memory_calls.load(Ordering::Acquire),
                            0,
                            "overflow refusal must happen before invoking supply_owner_memory"
                        );
                        assert_eq!(
                            job.state.owner_read_progress.committed(),
                            initial_progress,
                            "overflow refusal must leave owner_read_progress byte-identical"
                        );
                        assert!(engine.completed_syscalls.is_empty());
                    }
                }
                if let Ok(lease) = control.submission.take_execution_lease() {
                    let _ = running.restore_lease(lease);
                }
                drop(runtime);
            });
        }
    }

    #[test]
    fn serial_host_route_outcome_services_suspended_copyin_ipc_lock_and_owner_read_prefix() {
        use carrick_abi::{KernelAbi, LINUX_EFAULT, LinuxIovec, syscall::nr};
        use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
        use carrick_el1_abi::ipc::{
            End, IpcBacking, IpcHandback, IpcMmKey, IpcOpKind, IpcOperation, IpcUserVa,
            WriteProgress,
        };
        use carrick_el1_abi::{
            Aarch64ParkedContext, EL1_MM_PORTAL_OFFSET, El1MmHandle, MmPortalSlots,
            PortalGrantWindow, PortalOwnerWait, PortalWaitCause, ReservationMm,
        };
        use carrick_guest_mem::{
            CurrentMmMemory, GuestMemory, GuestVa, GuestWriteRange, MemoryError,
            MemoryPrepareError, MemoryReadSuspension, MemoryReadWait, MemorySupplyRequest,
            OwnedReadContinuation, PreparedGuestWrite, UserMemoryVenue,
        };
        use carrick_kernel::dispatch::OwnerReadProgress;
        use carrick_kernel::kernel::continuation::ipc as host_ipc;
        use carrick_kernel::kernel::continuation::{
            ContinuationCompletion, GuestOutputRange, fold_continuation_completion,
        };
        use carrick_sched_core::spaces::notification::SpaceWaitCause;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct NoWait;

        impl carrick_sched_core::LockWait<Aarch64ParkedContext> for NoWait {
            fn wait(&self, _attempt: u32) -> bool {
                false
            }
        }

        fn contended_pipe2_in_zone(
            zone: &'static carrick_el1_abi::ZoneTables,
            dispatcher: &SyscallDispatcher,
            context: &carrick_kernel::kernel::KernelContext,
            tid: ThreadId,
        ) -> Box<carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation> {
            use carrick_el1_abi::ipc::object_wait_key;
            use carrick_el1_abi::ipc::pipe::WaitFor;
            use carrick_kernel::el1_zone::HostLockWait;
            use std::sync::mpsc;
            use std::time::Duration;

            let owner = context.kernel().ipc().unwrap();
            let old = owner.create_pipe(65536).unwrap();
            for end in [End::Reader, End::Writer] {
                owner
                    .release(IpcBacking::Pipe { object: old, end }.encode())
                    .unwrap();
            }
            std::thread::scope(|scope| {
                let (held_tx, held_rx) = mpsc::channel();
                let (rel_tx, rel_rx) = mpsc::channel::<()>();
                let (done_tx, done_rx) = mpsc::channel();
                scope.spawn(move || {
                    let guard = zone
                        .object_wait(
                            object_wait_key(old, WaitFor::Writable).unwrap(),
                            &HostLockWait,
                            &|owned| {
                                let z = owned.zone();
                                carrick_sched_core::LockWait::complete_object_wake(
                                    &HostLockWait,
                                    z,
                                    owned,
                                );
                            },
                        )
                        .unwrap();
                    held_tx.send(()).unwrap();
                    let _ = rel_rx.recv_timeout(Duration::from_secs(10));
                    drop(guard);
                    let _ = done_tx.send(());
                });
                held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let registry = ThreadRegistry::new(tid);
                let futex = FutexTable::new();
                let mut memory =
                    carrick_kernel::dispatch::LinearMemory::new(0x71_0000, vec![0; 0x2000]);
                let outcome = dispatcher
                    .dispatch_threaded(
                        context,
                        SyscallRequest::new(
                            nr::PIPE2.raw(),
                            carrick_kernel::compat::SyscallArgs::from([0x71_1020, 0, 0, 0, 0, 0]),
                        ),
                        &mut memory,
                        &carrick_kernel::compat::CompatReporter::default(),
                        ThreadCtx::new(tid, &registry, &futex),
                    )
                    .unwrap();
                let _ = rel_tx.send(());
                done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let DispatchOutcome::IpcLockContended(op) = outcome else {
                    panic!("held lane lock must retain pipe2 create, got {outcome:?}");
                };
                op
            })
        }

        struct RefusingMemory {
            wait: PortalOwnerWait,
            inner: carrick_kernel::dispatch::LinearMemory,
            suspend_reads: bool,
            suspend_prepares: bool,
        }

        impl GuestMemory for RefusingMemory {
            fn read_bytes_raw(&self, address: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
                if self.suspend_reads {
                    return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(vec![0u8; len]),
                    })));
                }
                self.inner.read_bytes_raw(address, len)
            }

            fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
                self.inner.write_bytes_raw(address, bytes)
            }

            fn resume_read(
                &self,
                continuation: OwnedReadContinuation,
            ) -> Result<Vec<u8>, MemoryError> {
                Ok(continuation.take::<Vec<u8>>().unwrap())
            }

            fn user_memory_venue(&self) -> UserMemoryVenue {
                UserMemoryVenue::Owner
            }

            fn prepare_write(
                &mut self,
                _ranges: &[GuestWriteRange],
            ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
                if self.suspend_prepares {
                    return Err(MemoryPrepareError::OwnerWait(self.wait));
                }
                Err(MemoryPrepareError::Fault(MemoryError::OutOfBounds {
                    address: 0,
                    length: 0,
                }))
            }
        }
        impl CurrentMmMemory for RefusingMemory {}

        #[derive(Clone, Copy)]
        enum Case {
            OutputSuspended,
            WriteCopyInSuspended,
            PipeReadSuspended,
            SleepCopyInSuspended,
            IpcLockContended,
            IpcLockDisplacesRetained,
            SuspendedOwnerDisplacesRetained,
            PrefixRewritesErrno,
            ZeroPrefixPreservesErrno,
            ReturnPrefixOverflow,
            PreadSupplyReadyAdvancesOffset,
        }

        let cases = [
            (Case::OutputSuspended, 72_911),
            (Case::WriteCopyInSuspended, 72_912),
            (Case::PipeReadSuspended, 72_913),
            (Case::SleepCopyInSuspended, 72_914),
            (Case::IpcLockContended, 72_915),
            (Case::IpcLockDisplacesRetained, 72_916),
            (Case::SuspendedOwnerDisplacesRetained, 72_921),
            (Case::PrefixRewritesErrno, 72_917),
            (Case::ZeroPrefixPreservesErrno, 72_918),
            (Case::ReturnPrefixOverflow, 72_919),
            (Case::PreadSupplyReadyAdvancesOffset, 72_920),
        ];

        for (case, seed) in cases {
            let tmp_dir = if matches!(case, Case::PreadSupplyReadyAdvancesOffset) {
                let dir = tempfile::tempdir().unwrap();
                // 17 bytes prefix ("0123456789abcdef_") + 4 bytes at offset 17 ("HIJK")
                std::fs::write(dir.path().join("data"), b"0123456789abcdef_HIJKzzzz").unwrap();
                Some(dir)
            } else {
                None
            };
            let region = carrick_test_support::TestEl1Region::zeroed();
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().unwrap();
            // SAFETY: `region` is a complete zeroed TestEl1Region published for this scope.
            let slots = unsafe {
                &*((region.as_ptr() as usize + EL1_MM_PORTAL_OFFSET as usize)
                    as *const MmPortalSlots)
            };
            let carrier = NonZeroU64::MIN;
            assert!(slots.bind_carrier(carrier));

            crate::host_globals_tests::with_test_zone(zone, || {
                let mut dispatcher = SyscallDispatcher::new();
                if let Some(dir) = &tmp_dir {
                    dispatcher.set_fs_backend(Box::new(
                        carrick_vfs::fs_backend::HostFsBackend::from_path(dir.path()).unwrap(),
                    ));
                }
                let (runtime, scheduler, kernel, root, process, generation) =
                    test_carrier_graph_with_dispatcher!(seed, dispatcher);
                let registration = scheduler
                    .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                    .unwrap();
                let mm_raw = root.shared().mm().id().raw();
                let space_index = zone.spaces.publish_closed(mm_raw, 0x1000, 0x2000).unwrap();
                zone.spaces.open(space_index);
                let incarnation = NonZeroU64::MIN;
                let entry = zone.space_entry(NonZeroU64::new(mm_raw).unwrap()).unwrap();
                entry
                    .admit_notifications(incarnation, &NoWait, &|_| {})
                    .unwrap();
                assert!(zone.spaces.bind_selection(mm_raw));
                let revision = entry
                    .notifications(incarnation)
                    .unwrap()
                    .observe(SpaceWaitCause::Selection)
                    .revision();
                let mm = ReservationMm::new(mm_raw).unwrap();
                // SAFETY: `carrier`, `mm`, `incarnation`, and `revision` were just admitted above.
                let wait = unsafe {
                    PortalOwnerWait::from_owner(
                        El1MmHandle::from_admitted_owner(carrier, mm, incarnation),
                        PortalWaitCause::Selection,
                        revision,
                    )
                };
                let tid = root.thread().registry_id();
                let registry = Arc::new(ThreadRegistry::new(tid));
                let futex = Arc::new(FutexTable::new());
                let kicker: Arc<dyn VcpuRegistry> =
                    Arc::new(carrick_hal::GenericVcpuRegistry::new());
                let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                    Arc::clone(&registry),
                    Arc::clone(&futex),
                    Arc::new(NoopPlatformFutex),
                    Arc::new(|_| Arc::new(NoopPlatformFutex)),
                    kernel.process_fork_barrier.clone(),
                    kernel.crash_capture.clone(),
                    Some(root.thread().clone()),
                    Some(process.pid()),
                    root.thread().key().tid,
                    kernel.fatal_signal.current_generation(),
                    tid,
                    VcpuThreadRegistry::default(),
                    kicker.clone(),
                    carrick_hal::InGuestFlag::for_guest_thread(),
                    1_000,
                );
                state.guest_execution = Some(
                    kernel
                        .dispatcher
                        .enter_mm_executor_for_thread(
                            Some(root.thread().clone()),
                            kicker,
                            tid,
                            test_execution_slot(),
                        )
                        .unwrap(),
                );
                state.zone_mm = Some(mm.raw());
                state.service_kernel_context = Some(root.retain_exact());

                let mut engine = CrashCaptureTestEngine {
                    exec_support: true,
                    ..Default::default()
                };
                let reporter = carrick_kernel::compat::CompatReporter::default();

                let (frame, initial_progress, outcome) = match case {
                    Case::OutputSuspended => {
                        let mut mem = RefusingMemory {
                            wait,
                            inner: carrick_kernel::dispatch::LinearMemory::new(
                                0x2000,
                                vec![0; 0x2000],
                            ),
                            suspend_reads: false,
                            suspend_prepares: true,
                        };
                        let completion = ContinuationCompletion::ReturnWithGuestWrites(
                            0,
                            vec![
                                GuestOutputRange::new(
                                    GuestVa::new(0x2100),
                                    16,
                                    root.shared().mm().id(),
                                    mm_raw,
                                )
                                .unwrap(),
                            ],
                        );
                        let outcome = fold_continuation_completion(
                            completion,
                            &kernel.dispatcher,
                            &root,
                            &mut mem,
                            (root.shared().mm().id(), mm_raw),
                        )
                        .unwrap()
                        .unwrap();
                        assert!(matches!(outcome, DispatchOutcome::OutputSuspended(_)));
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::READ,
                            args: [0, 0x2100, 16, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::READ.raw()),
                        };
                        (frame, 0_u64, outcome)
                    }
                    Case::WriteCopyInSuspended => {
                        let mut mem = RefusingMemory {
                            wait,
                            inner: carrick_kernel::dispatch::LinearMemory::new(
                                0x2000,
                                vec![0; 0x2000],
                            ),
                            suspend_reads: true,
                            suspend_prepares: false,
                        };
                        let outcome = kernel
                            .dispatcher
                            .dispatch_threaded(
                                &root,
                                SyscallRequest::new(
                                    nr::WRITE.raw(),
                                    crate::compat::SyscallArgs([1, 0x2100, 4, 0, 0, 0]),
                                ),
                                &mut mem,
                                &reporter,
                                ThreadCtx::new(tid, &registry, &futex),
                            )
                            .unwrap();
                        assert!(matches!(outcome, DispatchOutcome::WriteCopyInSuspended(_)));
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::WRITE,
                            args: [1, 0x2100, 4, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::WRITE.raw()),
                        };
                        (frame, 0_u64, outcome)
                    }
                    Case::PipeReadSuspended => {
                        let mut pipe_mem =
                            carrick_kernel::dispatch::LinearMemory::new(0x2000, vec![0; 0x2000]);
                        assert_eq!(
                            kernel
                                .dispatcher
                                .dispatch_threaded(
                                    &root,
                                    SyscallRequest::new(
                                        nr::PIPE2.raw(),
                                        crate::compat::SyscallArgs([0x2020, 0, 0, 0, 0, 0]),
                                    ),
                                    &mut pipe_mem,
                                    &reporter,
                                    ThreadCtx::new(tid, &registry, &futex),
                                )
                                .unwrap(),
                            DispatchOutcome::Returned { value: 0 }
                        );
                        let rfd = i32::from_le_bytes(
                            pipe_mem.read_bytes(0x2020, 4).unwrap().try_into().unwrap(),
                        ) as u64;
                        let wfd = i32::from_le_bytes(
                            pipe_mem.read_bytes(0x2024, 4).unwrap().try_into().unwrap(),
                        ) as u64;
                        pipe_mem.write_bytes(0x2080, b"pipe").unwrap();
                        assert_eq!(
                            kernel
                                .dispatcher
                                .dispatch_threaded(
                                    &root,
                                    SyscallRequest::new(
                                        nr::WRITE.raw(),
                                        crate::compat::SyscallArgs([wfd, 0x2080, 4, 0, 0, 0]),
                                    ),
                                    &mut pipe_mem,
                                    &reporter,
                                    ThreadCtx::new(tid, &registry, &futex),
                                )
                                .unwrap(),
                            DispatchOutcome::Returned { value: 4 }
                        );
                        let iov = LinuxIovec {
                            iov_base: 0x2200,
                            iov_len: 4,
                        };
                        pipe_mem.write_bytes(0x2040, iov.abi_bytes()).unwrap();
                        let mut mem = RefusingMemory {
                            wait,
                            inner: pipe_mem,
                            suspend_reads: false,
                            suspend_prepares: true,
                        };
                        let outcome = kernel
                            .dispatcher
                            .dispatch_threaded(
                                &root,
                                SyscallRequest::new(
                                    nr::READV.raw(),
                                    crate::compat::SyscallArgs([rfd, 0x2040, 1, 0, 0, 0]),
                                ),
                                &mut mem,
                                &reporter,
                                ThreadCtx::new(tid, &registry, &futex),
                            )
                            .unwrap();
                        assert!(matches!(outcome, DispatchOutcome::PipeReadSuspended(_)));
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::READV,
                            args: [rfd, 0x2040, 1, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::READV.raw()),
                        };
                        (frame, 0_u64, outcome)
                    }
                    Case::SleepCopyInSuspended => {
                        let mut mem = RefusingMemory {
                            wait,
                            inner: carrick_kernel::dispatch::LinearMemory::new(
                                0x2000,
                                vec![0; 0x2000],
                            ),
                            suspend_reads: true,
                            suspend_prepares: false,
                        };
                        let outcome = kernel
                            .dispatcher
                            .dispatch_threaded(
                                &root,
                                SyscallRequest::new(
                                    nr::NANOSLEEP.raw(),
                                    crate::compat::SyscallArgs([0x2100, 0, 0, 0, 0, 0]),
                                ),
                                &mut mem,
                                &reporter,
                                ThreadCtx::new(tid, &registry, &futex),
                            )
                            .unwrap();
                        assert!(matches!(outcome, DispatchOutcome::SleepCopyInSuspended(_)));
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::NANOSLEEP,
                            args: [0x2100, 0, 0, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::NANOSLEEP.raw()),
                        };
                        (frame, 0_u64, outcome)
                    }
                    Case::IpcLockContended => {
                        let op = contended_pipe2_in_zone(zone, &kernel.dispatcher, &root, tid);
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::PIPE2,
                            args: [0x2800, 0, 0, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::PIPE2.raw()),
                        };
                        (frame, 0_u64, DispatchOutcome::IpcLockContended(op))
                    }
                    Case::IpcLockDisplacesRetained | Case::SuspendedOwnerDisplacesRetained => {
                        let ipc_owner = root.kernel().ipc().unwrap();
                        let object = ipc_owner.create_pipe(65536).unwrap();
                        let ipc_region = ipc_owner.region();
                        let pin = ipc_region
                            .fd(host_ipc::HostIpcWait)
                            .create_pinned(Description::new(
                                IpcBacking::Pipe {
                                    object,
                                    end: End::Reader,
                                }
                                .encode(),
                                AccessMode::ReadOnly,
                                StatusFlags::default(),
                            ))
                            .unwrap();
                        let table = ipc_owner.create_table(64, 16).unwrap();
                        ipc_region
                            .fd(host_ipc::HostIpcWait)
                            .install_pin(table, Fd(3), &pin, false)
                            .unwrap();
                        let token = ipc_region
                            .begin_operation(IpcOperation {
                                kind: IpcOpKind::PipeRead,
                                pin: pin.into_raw(),
                                object: object.to_raw(),
                                mm: IpcMmKey(mm_raw),
                                buf: IpcUserVa(0x2100),
                                progress: WriteProgress::new(4),
                                orig_x0: 3,
                                nr: nr::READ.raw() as u32,
                                handback: IpcHandback::Continue,
                                ..IpcOperation::EMPTY
                            })
                            .unwrap();
                        let retained =
                            host_ipc::RetainedIpcOperation::new(root.kernel(), token).unwrap();
                        state.pending_ipc_owner = Some(retained);
                        if matches!(case, Case::IpcLockDisplacesRetained) {
                            let op = contended_pipe2_in_zone(zone, &kernel.dispatcher, &root, tid);
                            let frame = carrick_hal::RawSyscall {
                                current_guest_sp: None,
                                number: nr::PIPE2,
                                args: [0x2800, 0, 0, 0, 0, 0],
                                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                                native_number: carrick_abi::NativeNr(nr::PIPE2.raw()),
                            };
                            (frame, 0_u64, DispatchOutcome::IpcLockContended(op))
                        } else {
                            let mut mem = RefusingMemory {
                                wait,
                                inner: carrick_kernel::dispatch::LinearMemory::new(
                                    0x2000,
                                    vec![0; 0x2000],
                                ),
                                suspend_reads: true,
                                suspend_prepares: false,
                            };
                            let outcome = kernel
                                .dispatcher
                                .dispatch_threaded(
                                    &root,
                                    SyscallRequest::new(
                                        nr::WRITE.raw(),
                                        crate::compat::SyscallArgs([1, 0x2100, 4, 0, 0, 0]),
                                    ),
                                    &mut mem,
                                    &reporter,
                                    ThreadCtx::new(tid, &registry, &futex),
                                )
                                .unwrap();
                            assert!(matches!(outcome, DispatchOutcome::WriteCopyInSuspended(_)));
                            let frame = carrick_hal::RawSyscall {
                                current_guest_sp: None,
                                number: nr::WRITE,
                                args: [1, 0x2100, 4, 0, 0, 0],
                                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                                native_number: carrick_abi::NativeNr(nr::WRITE.raw()),
                            };
                            (frame, 0_u64, outcome)
                        }
                    }
                    Case::PrefixRewritesErrno => {
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::READ,
                            args: [3, 0x2000, 32, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::READ.raw()),
                        };
                        (frame, 17_u64, DispatchOutcome::errno(LINUX_EFAULT))
                    }
                    Case::ZeroPrefixPreservesErrno => {
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::READ,
                            args: [3, 0x2000, 32, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::READ.raw()),
                        };
                        (frame, 0_u64, DispatchOutcome::errno(LINUX_EFAULT))
                    }
                    Case::ReturnPrefixOverflow => {
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::READ,
                            args: [3, 0x2000, 32, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::READ.raw()),
                        };
                        (
                            frame,
                            i64::MAX as u64,
                            DispatchOutcome::Returned { value: 1 },
                        )
                    }
                    Case::PreadSupplyReadyAdvancesOffset => {
                        let mut open_mem =
                            carrick_kernel::dispatch::LinearMemory::new(0x2800, vec![0; 0x100]);
                        open_mem.write_bytes(0x2800, b"/data\0").unwrap();
                        let DispatchOutcome::Returned { value: fd } = kernel
                            .dispatcher
                            .dispatch_threaded(
                                &root,
                                SyscallRequest::new(
                                    nr::OPENAT.raw(),
                                    crate::compat::SyscallArgs([
                                        carrick_abi::LINUX_AT_FDCWD,
                                        0x2800,
                                        0,
                                        0,
                                        0,
                                        0,
                                    ]),
                                ),
                                &mut open_mem,
                                &reporter,
                                ThreadCtx::new(tid, &registry, &futex),
                            )
                            .unwrap()
                        else {
                            panic!("OPENAT must succeed");
                        };
                        engine
                            .supply_memory_outcomes
                            .lock()
                            .unwrap()
                            .push_back(Ok(true));
                        let grant = MemorySupplyRequest::Grant(
                            PortalGrantWindow::decode([
                                1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
                            ])
                            .expect("valid grant window"),
                        );
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::PREAD64,
                            args: [fd as u64, 0x2000, 21, 0, 0, 0],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::PREAD64.raw()),
                        };
                        (
                            frame,
                            10_u64,
                            DispatchOutcome::OwnerMemorySupply {
                                request: grant,
                                committed: 7,
                            },
                        )
                    }
                };

                let request = SyscallRequest::from_raw(frame);
                state.syscall_completion =
                    SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                        PreparedSyscall {
                            request,
                            original_args: request.args,
                        },
                        root.retain_exact(),
                        None,
                    ));
                state.owner_read_progress = OwnerReadProgress::new()
                    .checked_add(initial_progress)
                    .expect("initial progress");

                let task = executor::tests::task_state(&root, seed as u64);
                let binding = executor::tests::hvpatch_test_binding(&root, &task, seed as u64);
                let mut snapshot = task.cpu;
                let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut snapshot else {
                    unreachable!()
                };
                let cpu = Arc::make_mut(cpu);
                cpu.asid_generation = process.asid_generation();
                cpu.syscall_continuation =
                    Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                        sequence: 1,
                        state: 1,
                        trap_kind: 1,
                        response_action: 0,
                        flags: 0,
                        native_nr: frame.number.raw(),
                        args: frame.args,
                        x8: frame.number.raw(),
                        resume_pc: 0x4004,
                        spsr: 0,
                        fp: 0x7000,
                        lr: 0x4100,
                        sp: 0x430000,
                        esr: 0x15 << 26,
                        return_value: 0,
                        resume_x16: 0,
                        resume_x17: 0,
                    });
                engine.snapshot_cpu = Some(snapshot);

                let mut job =
                    suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
                let mut running = scheduler.try_take(&registration).unwrap().unwrap();
                assert_eq!(running.generation(), generation);
                let need_resched = AtomicBool::new(false);
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                control.binding = Some(&binding);

                let routed = job.route_outcome(&mut engine, &mut control, frame, outcome);
                match case {
                    Case::OutputSuspended => {
                        let exit = routed.expect("OutputSuspended must park");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone {
                                resume: OwnedSyscallResume::Output(_),
                                ..
                            }
                        ));
                    }
                    Case::WriteCopyInSuspended => {
                        let exit = routed.expect("WriteCopyInSuspended must park");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone {
                                resume: OwnedSyscallResume::Io(OwnedIoResume::PreparedWrite(_)),
                                ..
                            }
                        ));
                    }
                    Case::PipeReadSuspended => {
                        let exit = routed.expect("PipeReadSuspended must park");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone {
                                resume: OwnedSyscallResume::Io(OwnedIoResume::PipeRead(_)),
                                ..
                            }
                        ));
                    }
                    Case::SleepCopyInSuspended => {
                        let exit = routed.expect("SleepCopyInSuspended must park");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone {
                                resume: OwnedSyscallResume::Sleep(_),
                                ..
                            }
                        ));
                    }
                    Case::IpcLockContended => {
                        let exit = routed.expect("IpcLockContended must park");
                        assert!(matches!(
                            exit,
                            executor::ExecutorExit::BlockedContinuation { .. }
                        ));
                        assert!(matches!(
                            job.phase,
                            HvpatchProductionPhase::ResumeOwnerZone {
                                resume: OwnedSyscallResume::IpcLock(_),
                                ..
                            }
                        ));
                    }
                    Case::IpcLockDisplacesRetained => {
                        let err = routed.expect_err("IPC lock displacement must fail closed");
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(RuntimeError::Configuration(ref msg))
                                    if msg == "IPC lock wait would displace another retained operation"
                            ),
                            "unexpected displacement error: {err:?}"
                        );
                        assert!(matches!(job.phase, HvpatchProductionPhase::Resident));
                        assert!(engine.completed_syscalls.is_empty());
                        let kept =
                            job.state.pending_ipc_owner.as_ref().expect(
                                "refused IPC lock displacement must keep pending_ipc_owner",
                            );
                        assert!(
                            kept.object().is_ok(),
                            "refused IPC lock displacement must leave retained IPC token live"
                        );
                    }
                    Case::SuspendedOwnerDisplacesRetained => {
                        let err =
                            routed.expect_err("suspended owner displacement must fail closed");
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(RuntimeError::Configuration(ref msg))
                                    if msg == "suspended owner wait would displace another retained operation"
                            ),
                            "unexpected suspended displacement error: {err:?}"
                        );
                        assert!(matches!(job.phase, HvpatchProductionPhase::Resident));
                        assert!(engine.completed_syscalls.is_empty());
                        let kept = job.state.pending_ipc_owner.as_ref().expect(
                            "refused suspended owner displacement must keep pending_ipc_owner",
                        );
                        assert!(
                            kept.object().is_ok(),
                            "refused suspended owner displacement must leave retained IPC token live"
                        );
                    }
                    Case::PrefixRewritesErrno => {
                        let exit = routed.expect("prefix Errno rewrite must succeed");
                        assert!(matches!(exit, executor::ExecutorExit::Syscall));
                        assert_eq!(engine.completed_syscalls, vec![17]);
                        assert_eq!(job.state.owner_read_progress.committed(), 0);
                    }
                    Case::ZeroPrefixPreservesErrno => {
                        let exit = routed.expect("zero-prefix Errno must succeed as errno");
                        assert!(matches!(exit, executor::ExecutorExit::Syscall));
                        assert_eq!(engine.completed_syscalls, vec![LINUX_EFAULT.guest_retval()]);
                        assert_eq!(job.state.owner_read_progress.committed(), 0);
                    }
                    Case::ReturnPrefixOverflow => {
                        let err = routed.expect_err("return prefix overflow must fail closed");
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(RuntimeError::Configuration(ref msg))
                                    if msg == "owner read return overflow"
                            ),
                            "unexpected return overflow error: {err:?}"
                        );
                        assert_eq!(
                            job.state.owner_read_progress.committed(),
                            i64::MAX as u64,
                            "refused return overflow must leave owner_read_progress byte-identical"
                        );
                        assert!(engine.completed_syscalls.is_empty());
                    }
                    Case::PreadSupplyReadyAdvancesOffset => {
                        let exit = routed.expect("PREAD64 supply-ready must complete");
                        assert!(matches!(exit, executor::ExecutorExit::Syscall));
                        assert_eq!(engine.supply_memory_calls.load(Ordering::Acquire), 1);
                        assert_eq!(engine.completed_syscalls, vec![21]);
                        assert_eq!(
                            engine.guest_memory.get(&0x2011).map(Vec::as_slice),
                            Some(b"HIJK".as_slice())
                        );
                        assert_eq!(job.state.owner_read_progress.committed(), 0);
                    }
                }
                if let Ok(lease) = control.submission.take_execution_lease() {
                    let _ = running.restore_lease(lease);
                }
                drop(runtime);
            });
            drop(tmp_dir);
        }
    }

    #[test]
    fn serial_host_route_outcome_immediate_owner_cancellation_custody() {
        use carrick_abi::syscall::nr;
        use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
        use carrick_el1_abi::ipc::{
            End, IpcBacking, IpcError, IpcHandback, IpcMmKey, IpcOpKind, IpcOpToken, IpcOperation,
            IpcUserVa, WriteProgress,
        };
        use carrick_el1_abi::{Aarch64ParkedContext, EL1_MM_PORTAL_OFFSET, MmPortalSlots};
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
        use carrick_kernel::kernel::continuation::ipc as host_ipc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct NoWait;

        impl carrick_sched_core::LockWait<Aarch64ParkedContext> for NoWait {
            fn wait(&self, _attempt: u32) -> bool {
                false
            }
        }

        #[derive(Clone, Copy)]
        enum CancelCustodyCase {
            /// Immediate `OwnerCancelled(NativeFatal)` passes through
            /// `classify_service_contention` as `Other` and transfers custody to
            /// `finish_owner_cancellation`, which releases the exact IPC pin
            /// BEFORE terminal handoff (`cancel_native_owner_wait`) and leaves
            /// `pending_ipc_owner == None`.
            ReleasesPinBeforeHandoff,
            /// If `route_outcome` fails closed BEFORE reaching
            /// `finish_owner_cancellation` (missing completion origin),
            /// `classify_service_contention`'s `Other` path must NOT have
            /// prematurely consumed or dropped `pending_ipc_owner`.
            MissingOriginPreservesPendingIpc,
        }

        for (case, seed) in [
            (CancelCustodyCase::ReleasesPinBeforeHandoff, 72_931_i32),
            (
                CancelCustodyCase::MissingOriginPreservesPendingIpc,
                72_932_i32,
            ),
        ] {
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let region = Box::leak(Box::new(carrick_test_support::TestEl1Region::zeroed()));
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().unwrap();
            // SAFETY: `region` is a complete zeroed TestEl1Region published for this scope.
            let slots = unsafe {
                &*((region.as_ptr() as usize + EL1_MM_PORTAL_OFFSET as usize)
                    as *const MmPortalSlots)
            };
            assert!(slots.bind_carrier(NonZeroU64::MIN));

            crate::host_globals_tests::with_test_zone(zone, || {
                let dispatcher = SyscallDispatcher::new();
                let (runtime, scheduler, kernel, root, process, generation) =
                    test_carrier_graph_with_dispatcher!(seed, dispatcher);
                root.thread()
                    .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
                let mm_raw = root.shared().mm().id().raw();
                let space_index = zone
                    .spaces
                    .publish_closed(mm_raw, 0x8000_0000, 0x8000_0000)
                    .unwrap();
                zone.spaces.open(space_index);
                let incarnation = NonZeroU64::MIN;
                let entry = zone.space_entry(NonZeroU64::new(mm_raw).unwrap()).unwrap();
                entry
                    .admit_notifications(incarnation, &NoWait, &|_| {})
                    .unwrap();
                assert!(zone.spaces.bind_selection(mm_raw));
                let mut native_owner = tests::native_owner_fixture(&root, zone);
                let sibling = root
                    .kernel()
                    .reserve_thread_clone(
                        &root,
                        carrick_kernel::kernel::ClonePlan::from_flags(
                            carrick_abi::LinuxCloneFlags::VM
                                | carrick_abi::LinuxCloneFlags::SIGHAND
                                | carrick_abi::LinuxCloneFlags::THREAD,
                        )
                        .unwrap(),
                        None,
                    )
                    .unwrap()
                    .prepare(ThreadId::synthetic_for_tests(seed + 100))
                    .unwrap()
                    .commit_for_el1()
                    .unwrap()
                    .into_context()
                    .unwrap();
                tests::native_owner_add_sibling(&mut native_owner, &sibling);
                let native_owner = Arc::new(native_owner);

                let registration = scheduler
                    .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                    .unwrap();
                let tid = root.thread().registry_id();
                let registry = Arc::new(ThreadRegistry::new(tid));
                let futex = Arc::new(FutexTable::new());
                let kicker: Arc<dyn VcpuRegistry> =
                    Arc::new(carrick_hal::GenericVcpuRegistry::new());
                let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                    Arc::clone(&registry),
                    Arc::clone(&futex),
                    Arc::new(NoopPlatformFutex),
                    Arc::new(|_| Arc::new(NoopPlatformFutex)),
                    kernel.process_fork_barrier.clone(),
                    kernel.crash_capture.clone(),
                    Some(root.thread().clone()),
                    Some(process.pid()),
                    root.thread().key().tid,
                    kernel.fatal_signal.current_generation(),
                    tid,
                    VcpuThreadRegistry::default(),
                    kicker.clone(),
                    carrick_hal::InGuestFlag::for_guest_thread(),
                    1_000,
                );
                state.guest_execution = Some(
                    kernel
                        .dispatcher
                        .enter_mm_executor_for_thread(
                            Some(root.thread().clone()),
                            kicker,
                            tid,
                            test_execution_slot(),
                        )
                        .unwrap(),
                );
                state.zone_mm = Some(mm_raw);
                state.service_kernel_context = Some(root.retain_exact());

                let ipc_owner = root.kernel().ipc().unwrap();
                let object = ipc_owner.create_pipe(65536).unwrap();
                let ipc_region = ipc_owner.region();
                let pin = ipc_region
                    .fd(host_ipc::HostIpcWait)
                    .create_pinned(Description::new(
                        IpcBacking::Pipe {
                            object,
                            end: End::Reader,
                        }
                        .encode(),
                        AccessMode::ReadOnly,
                        StatusFlags::default(),
                    ))
                    .unwrap();
                let table = ipc_owner.create_table(64, 16).unwrap();
                ipc_region
                    .fd(host_ipc::HostIpcWait)
                    .install_pin(table, Fd(3), &pin, false)
                    .unwrap();
                let raw_token = ipc_region
                    .begin_operation(IpcOperation {
                        kind: IpcOpKind::PipeRead,
                        pin: pin.into_raw(),
                        object: object.to_raw(),
                        mm: IpcMmKey(mm_raw),
                        buf: IpcUserVa(0x2100),
                        progress: WriteProgress::new(4),
                        orig_x0: 3,
                        nr: nr::READ.raw() as u32,
                        handback: IpcHandback::Continue,
                        ..IpcOperation::EMPTY
                    })
                    .unwrap()
                    .into_raw();
                let retained = host_ipc::RetainedIpcOperation::new(
                    root.kernel(),
                    IpcOpToken::from_raw(raw_token),
                )
                .unwrap();
                state.pending_ipc_owner = Some(retained);

                // Baseline before routing: the retained operation is live and
                // holds its exact endpoint pin (fd hold = 1, op pin + probe = 2).
                assert!(
                    ipc_region
                        .operation(&IpcOpToken::from_raw(raw_token))
                        .is_ok()
                );
                let (pre_pin, _) = ipc_region
                    .fd(host_ipc::HostIpcWait)
                    .pin(table, Fd(3))
                    .unwrap();
                assert_eq!(
                    ipc_region
                        .fd(host_ipc::HostIpcWait)
                        .holds(&pre_pin)
                        .unwrap(),
                    (1, 2),
                    "retained IPC operation must hold its exact endpoint pin before routing"
                );
                ipc_region.fd(host_ipc::HostIpcWait).unpin(pre_pin).unwrap();

                let frame = carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: nr::READ,
                    args: [3, 0x2100, 4, 0, 0, 0],
                    guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    native_number: carrick_abi::NativeNr(nr::READ.raw()),
                };
                if matches!(case, CancelCustodyCase::ReleasesPinBeforeHandoff) {
                    let request = SyscallRequest::from_raw(frame);
                    state.syscall_completion =
                        SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                            PreparedSyscall {
                                request,
                                original_args: request.args,
                            },
                            root.retain_exact(),
                            None,
                        ));
                }

                let observed_pin_released_before_handoff = Arc::new(AtomicBool::new(false));
                let observer_kernel = Arc::clone(root.kernel());
                let observer_flag = Arc::clone(&observed_pin_released_before_handoff);
                let mut engine = CrashCaptureTestEngine {
                    exec_support: true,
                    native_owner: Some(native_owner),
                    cancel_native_owner_wait_observer: Some(Box::new(move || {
                        let owner = observer_kernel.ipc().unwrap();
                        let region = owner.region();
                        assert!(
                            matches!(
                                region.operation(&IpcOpToken::from_raw(raw_token)),
                                Err(IpcError::Stale)
                            ),
                            "explicit cancellation release must retire the IPC operation before terminal handoff"
                        );
                        let (check_pin, _) =
                            region.fd(host_ipc::HostIpcWait).pin(table, Fd(3)).unwrap();
                        assert_eq!(
                            region.fd(host_ipc::HostIpcWait).holds(&check_pin).unwrap(),
                            (1, 1),
                            "explicit cancellation release must drop the exact IPC pin before terminal handoff"
                        );
                        region.fd(host_ipc::HostIpcWait).unpin(check_pin).unwrap();
                        observer_flag.store(true, Ordering::Release);
                    })),
                    ..Default::default()
                };

                let task = executor::tests::task_state(&root, seed as u64);
                let binding = executor::tests::hvpatch_test_binding(&root, &task, seed as u64);
                let mut snapshot = task.cpu;
                let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut snapshot else {
                    unreachable!()
                };
                let cpu = Arc::make_mut(cpu);
                cpu.asid_generation = process.asid_generation();
                cpu.syscall_continuation =
                    Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                        sequence: 1,
                        state: 1,
                        trap_kind: 1,
                        response_action: 0,
                        flags: 0,
                        native_nr: frame.number.raw(),
                        args: frame.args,
                        x8: frame.number.raw(),
                        resume_pc: 0x4004,
                        spsr: 0,
                        fp: 0x7000,
                        lr: 0x4100,
                        sp: 0x430000,
                        esr: 0x15 << 26,
                        return_value: 0,
                        resume_x16: 0,
                        resume_x17: 0,
                    });
                engine.snapshot_cpu = Some(snapshot);

                let mut job =
                    suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
                let mut running = scheduler.try_take(&registration).unwrap().unwrap();
                assert_eq!(running.generation(), generation);
                let need_resched = AtomicBool::new(false);
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                control.binding = Some(&binding);

                let routed = job.route_outcome(
                    &mut engine,
                    &mut control,
                    frame,
                    DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::NativeFatal),
                );
                match case {
                    CancelCustodyCase::ReleasesPinBeforeHandoff => {
                        let exit = routed.expect("immediate OwnerCancelled must settle cleanly");
                        assert!(matches!(exit, executor::ExecutorExit::Syscall));
                        assert!(
                            observed_pin_released_before_handoff.load(Ordering::Acquire),
                            "terminal handoff must observe the IPC pin already released"
                        );
                        assert_eq!(engine.native_owner_cancellations, 1);
                        assert!(
                            job.state.pending_ipc_owner.is_none(),
                            "immediate cancellation must leave no pending_ipc_owner"
                        );
                        assert!(job.state.syscall_completion.is_idle());
                        assert!(engine.completed_syscalls.is_empty());
                    }
                    CancelCustodyCase::MissingOriginPreservesPendingIpc => {
                        let err = routed.expect_err(
                            "immediate OwnerCancelled without completion origin must fail closed",
                        );
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(RuntimeError::Configuration(ref msg))
                                    if msg == "trap owner wait lost guest completion ownership"
                            ),
                            "unexpected missing-origin error: {err:?}"
                        );
                        assert_eq!(engine.native_owner_cancellations, 0);
                        assert!(!observed_pin_released_before_handoff.load(Ordering::Acquire));
                        let kept = job.state.pending_ipc_owner.as_ref().expect(
                            "Other path before finish_owner_cancellation must not prematurely consume pending_ipc_owner",
                        );
                        assert!(
                            kept.object().is_ok(),
                            "preserved retained IPC operation must stay live before explicit cancellation release"
                        );
                        assert!(
                            ipc_region
                                .operation(&IpcOpToken::from_raw(raw_token))
                                .is_ok(),
                            "IPC operation must remain live until finish_owner_cancellation releases it"
                        );
                        let (still_pin, _) = ipc_region
                            .fd(host_ipc::HostIpcWait)
                            .pin(table, Fd(3))
                            .unwrap();
                        assert_eq!(
                            ipc_region
                                .fd(host_ipc::HostIpcWait)
                                .holds(&still_pin)
                                .unwrap(),
                            (1, 2),
                            "exact IPC pin must remain held when finish_owner_cancellation is not reached"
                        );
                        ipc_region
                            .fd(host_ipc::HostIpcWait)
                            .unpin(still_pin)
                            .unwrap();
                        // Releasing the preserved token explicitly drops the exact pin.
                        drop(job.state.pending_ipc_owner.take());
                        assert!(matches!(
                            ipc_region.operation(&IpcOpToken::from_raw(raw_token)),
                            Err(IpcError::Stale)
                        ));
                    }
                }
                if let Ok(lease) = control.submission.take_execution_lease() {
                    let _ = running.restore_lease(lease);
                }
                drop(runtime);
            });
        }
    }

    /// #4118 / #4142: HVF production entry (`ProductionHvpatchLoopJob::poll_with_engine_typed`
    /// -> `binding.rs` `zone_exit` classification -> `reconcile_zone_exit` ->
    /// shared `zone::settle_switched_current`).
    ///
    /// Covers the switched-current stops on one loaded HVF slot:
    /// 1. Ring-owned member stopped on `Ok(None)` (non-fault EL0 preemption):
    ///    requeued onto the slot's ring run queue behind its peer with live EL0
    ///    registers preserved, zero host adoptions, zero forward refusals.
    /// 2. Ring-owned member stopped on `Err(TrapError::EL0Fault)`: fails closed
    ///    with typed, counted `NativeMemberForwardUnsupported` (never requeued
    ///    at the faulting instruction -> no livelock, never host-adopted).
    /// 3. Host-owned sibling stopped on `Err(TrapError::EL0Fault)`: still hands
    ///    back to host custody (`exit_adoptions += 1`) so its own executor can
    ///    deliver the fault signal.
    /// 4. Ring-owned member stopped on `Ok(Some(raw))` syscall forward: fails
    ///    closed with `NativeMemberForwardUnsupported` and zero host adoption.
    /// 5. A forked child stopped on `Ok(None)` in its own address space, not
    ///    the loaded process's: requeued exactly as in 1 (#4324).
    #[test]
    fn serial_host_hvf_reconcile_zone_exit_requeues_native_el0_and_refuses_native_el0_fault() {
        use carrick_abi::syscall::nr;
        use carrick_el1_abi::SlotId;
        use carrick_sched_core::ThreadIdentity;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone, Copy)]
        enum Case {
            NativeEl0Requeues,
            NativeEl0FaultRefuses,
            HostEl0FaultHandsBack,
            NativeSyscallRefuses,
            ForkedChildEl0Requeues,
        }

        for (case, seed) in [
            (Case::NativeEl0Requeues, 72_941_i32),
            (Case::NativeEl0FaultRefuses, 72_942_i32),
            (Case::HostEl0FaultHandsBack, 72_943_i32),
            (Case::NativeSyscallRefuses, 72_944_i32),
            (Case::ForkedChildEl0Requeues, 72_945_i32),
        ] {
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let region = Box::leak(Box::new(carrick_test_support::TestEl1Region::zeroed()));
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().unwrap();

            crate::host_globals_tests::with_test_zone(zone, || {
                let dispatcher = SyscallDispatcher::new();
                let (runtime, scheduler, kernel, root, process, generation) =
                    test_carrier_graph_with_dispatcher!(seed, dispatcher);
                root.thread()
                    .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
                let mm_raw = root.shared().mm().id().raw();
                let space_index = zone
                    .spaces
                    .publish_closed(mm_raw, 0x8000_0000, 0x8000_0000)
                    .unwrap();
                zone.spaces.open(space_index);
                // The address space the switched thread runs in.
                let switched_mm = if matches!(case, Case::ForkedChildEl0Requeues) {
                    let child = mm_raw + 0x1000;
                    let index = zone
                        .spaces
                        .publish_closed(child, 0x9000_0000, 0x9000_0000)
                        .unwrap();
                    zone.spaces.open(index);
                    child
                } else {
                    mm_raw
                };
                let slot = SlotId::new(0);
                let passes = carrick_sched_core::OwedPasses::new();
                zone.drive(slot, 1, &passes);
                zone.publish_slot(slot, mm_raw, Some(0), 0, &passes);

                let make_identity = |tid, serial, mm, generation_raw| ThreadIdentity {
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
                // Park the loaded host thread's home record on slot 0.
                let own = zone
                    .current_or_new(
                        slot,
                        make_identity(
                            root.thread().key().tid.raw() as u64,
                            root.thread().key().serial.raw(),
                            mm_raw,
                            generation.raw(),
                        ),
                    )
                    .unwrap();
                assert!(zone.requeue_preempted(slot, own, &passes).is_queued());
                assert_eq!(zone.slot(slot).host_record(), Some(own));

                let switched_is_native = !matches!(case, Case::HostEl0FaultHandsBack);
                let switched = zone
                    .alloc_record(make_identity(
                        (seed + 10) as u64,
                        (seed + 110) as u64,
                        switched_mm,
                        if switched_is_native { 0 } else { 1 },
                    ))
                    .unwrap();
                if switched_is_native {
                    assert!(zone.mark_native_owned(switched));
                }
                let peer = zone
                    .alloc_record(make_identity(
                        (seed + 20) as u64,
                        (seed + 120) as u64,
                        mm_raw,
                        0,
                    ))
                    .unwrap();
                assert!(zone.mark_native_owned(peer));
                assert!(zone.requeue_preempted(slot, switched, &passes).is_queued());
                assert_eq!(zone.switch_in(slot, &passes), Some(own));
                assert!(zone.requeue_preempted(slot, own, &passes).is_queued());
                assert_eq!(zone.switch_in(slot, &passes), Some(switched));
                assert!(zone.requeue_preempted(slot, peer, &passes).is_queued());
                assert_eq!(zone.slot(slot).current(), Some(switched));
                assert_eq!(zone.slot(slot).host_record(), Some(own));

                let registration = scheduler
                    .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                    .unwrap();
                let tid = root.thread().registry_id();
                let registry = Arc::new(ThreadRegistry::new(tid));
                let futex = Arc::new(FutexTable::new());
                let kicker: Arc<dyn VcpuRegistry> =
                    Arc::new(carrick_hal::GenericVcpuRegistry::new());
                let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                    Arc::clone(&registry),
                    Arc::clone(&futex),
                    Arc::new(NoopPlatformFutex),
                    Arc::new(|_| Arc::new(NoopPlatformFutex)),
                    kernel.process_fork_barrier.clone(),
                    kernel.crash_capture.clone(),
                    Some(root.thread().clone()),
                    Some(process.pid()),
                    root.thread().key().tid,
                    kernel.fatal_signal.current_generation(),
                    tid,
                    VcpuThreadRegistry::default(),
                    kicker.clone(),
                    carrick_hal::InGuestFlag::for_guest_thread(),
                    1_000,
                );
                state.zone_mm = Some(mm_raw);
                state.service_kernel_context = Some(root.retain_exact());

                let mut task = executor::tests::task_state(&root, seed as u64);
                task.asid_generation = process.asid_generation();
                let binding = executor::tests::hvpatch_test_binding(&root, &task, seed as u64);
                // The loaded task's stage-1 lease: a settled thread gets its
                // own roots back from it.
                let binding = Arc::new(
                    continuation::HvpatchTaskBinding::new_with_stage1_mm(
                        binding.identity(),
                        Arc::clone(binding.quantum()),
                        Box::new(()),
                        process.stage1_mm_lease().unwrap(),
                    )
                    .unwrap(),
                );
                let mut gprs = [0u64; 31];
                gprs[0] = 0xdead_beef_cafe_4142;
                gprs[1] = 0x1122_3344_5566_7788;
                let snapshot = carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                    carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                        gprs,
                        pc: 0x6000_4142,
                        pstate: 0x2000_0000,
                        trap_pc: 0x6000_4142,
                        trap_pstate: 0x2000_0000,
                        sp_el0: 0x7fff_f000,
                        elr_el1: 0x6000_4142,
                        spsr_el1: 0x2000_0000,
                        ttbr0: 0,
                        ttbr1: 0,
                        tcr: 0,
                        sctlr_el1: 0,
                        mair_el1: 0,
                        vbar_el1: 0,
                        cpacr_el1: 0,
                        cntkctl_el1: 0,
                        tpidr_el1: 0,
                        actlr_el1: 0,
                        tpidr_el0: 0x6000_8000,
                        tpidrro_el0: 0,
                        contextidr_el1: 0,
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
                        mm_generation: mm_raw,
                        asid_generation: process.asid_generation(),
                    },
                );
                let mut engine = CrashCaptureTestEngine {
                    exec_support: true,
                    mailbox_slot: Some(0),
                    snapshot_cpu: Some(snapshot),
                    ..Default::default()
                };
                match case {
                    Case::NativeEl0Requeues => {}
                    // The executor installed the loaded thread's space; EL1
                    // installs the child's before it runs the child.
                    Case::ForkedChildEl0Requeues => {
                        engine.while_in_guest = Some(Box::new(move || {
                            assert!(zone.install_space(slot, switched_mm).is_some());
                        }));
                    }
                    Case::NativeEl0FaultRefuses | Case::HostEl0FaultHandsBack => {
                        engine.next_syscall_error = Some(TrapError::el0_fault(
                            0x9200_0007,
                            0x6000_4142,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            false,
                        ));
                    }
                    Case::NativeSyscallRefuses => {
                        engine.next_syscall = Some(carrick_hal::RawSyscall {
                            current_guest_sp: None,
                            number: nr::GETPID,
                            args: [0; 6],
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(nr::GETPID.raw()),
                        });
                    }
                }

                let mut job =
                    suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
                let mut running = scheduler.try_take(&registration).unwrap().unwrap();
                assert_eq!(running.generation(), generation);
                let need_resched = AtomicBool::new(false);
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: Some(&registration),
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                        running.take_lease(),
                    )),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                control.binding = Some(&binding);

                let adoptions_before = zone.counters.exit_adoptions.load(Ordering::Relaxed);
                let refusals_before = zone
                    .counters
                    .native_member_forward_refusals
                    .load(Ordering::Relaxed);
                let queued_before = zone.slot(slot).queued();

                let outcome = job.poll_with_engine_typed(&mut engine, &mut control);
                match case {
                    Case::NativeEl0Requeues | Case::ForkedChildEl0Requeues => {
                        let exit = outcome.expect("native EL0 preemption must requeue cleanly");
                        assert!(
                            matches!(
                                exit,
                                executor::ExecutorExit::BlockedContinuation { ref continuation, .. }
                                    if matches!(
                                        continuation.as_ref(),
                                        carrick_kernel::kernel::continuation::BlockedContinuation::ZoneFutexWait(_)
                                    )
                            ),
                            "expected own thread to settle into ZoneFutexWait continuation, got {exit:?}"
                        );
                        assert_eq!(zone.slot(slot).current(), None);
                        assert_eq!(zone.slot(slot).queued(), queued_before + 1);
                        assert_eq!(
                            zone.counters.exit_adoptions.load(Ordering::Relaxed),
                            adoptions_before
                        );
                        assert_eq!(
                            zone.counters
                                .native_member_forward_refusals
                                .load(Ordering::Relaxed),
                            refusals_before
                        );
                        // SAFETY: switched is queued off-CPU.
                        let saved = unsafe { *zone.record(switched).ctx_mut() };
                        assert_eq!(saved.native.pc, 0x6000_4142);
                        assert_eq!(saved.native.x[0], 0xdead_beef_cafe_4142);
                    }
                    Case::NativeEl0FaultRefuses | Case::NativeSyscallRefuses => {
                        let err = outcome.expect_err(
                            "switched ring-owned EL0Fault or HVF syscall forward must fail closed",
                        );
                        assert!(
                            matches!(
                                err,
                                ProductionHvpatchPollError::Runtime(
                                    RuntimeError::NativeMemberForwardUnsupported {
                                        lane: "persistent_loaded",
                                        slot: 0,
                                        record,
                                        incarnation,
                                        native: None,
                                    }
                                ) if record == switched.raw()
                                    && incarnation == zone.record_ref(switched).incarnation
                            ),
                            "expected typed NativeMemberForwardUnsupported, got {err:?}"
                        );
                        assert_eq!(
                            zone.counters
                                .native_member_forward_refusals
                                .load(Ordering::Acquire),
                            refusals_before + 1
                        );
                        assert_eq!(
                            zone.counters.exit_adoptions.load(Ordering::Relaxed),
                            adoptions_before
                        );
                        assert_eq!(
                            zone.slot(slot).current(),
                            Some(switched),
                            "refused ring-owned member must remain OnCpu, never requeued"
                        );
                        assert_eq!(zone.slot(slot).queued(), queued_before);
                    }
                    Case::HostEl0FaultHandsBack => {
                        let exit = outcome.expect("host-owned EL0Fault must hand back to host");
                        assert!(
                            matches!(
                                exit,
                                executor::ExecutorExit::BlockedContinuation { ref continuation, .. }
                                    if matches!(
                                        continuation.as_ref(),
                                        carrick_kernel::kernel::continuation::BlockedContinuation::ZoneFutexWait(_)
                                    )
                            ),
                            "expected host-owned EL0Fault to settle into ZoneFutexWait, got {exit:?}"
                        );
                        assert_eq!(
                            zone.counters.exit_adoptions.load(Ordering::Relaxed),
                            adoptions_before + 1
                        );
                        assert_eq!(
                            zone.counters
                                .native_member_forward_refusals
                                .load(Ordering::Relaxed),
                            refusals_before
                        );
                    }
                }

                if let Ok(lease) = control.submission.take_execution_lease() {
                    let _ = running.restore_lease(lease);
                }
                drop(runtime);
            });
        }
    }
}
