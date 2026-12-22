use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::{self, ThreadId as HostThreadId};
use std::time::{Duration, Instant};

use carrick_abi::LinuxCloneFlags;
use carrick_hal::ThreadId;
use carrick_hal::threaded::{Aarch64SyscallContinuationV1, Aarch64TaskCpuStateV1, GuestCpuState};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use carrick_kernel::kernel::CarrierProcess;
use carrick_kernel::kernel::PreemptionDriver;

use super::{
    ExecBindingTransition, ExecutionLeaseAuthoritySlot, ExecutorBoundaryAudit, ExecutorCpuReceipt,
    ExecutorExit, ExecutorPool, ExecutorPoolConfig, ExecutorPoolEvent, ExecutorSaveError,
    ExecutorSubmissionContext, HvpatchQuantumControl, PersistentExecutor,
    PersistentExecutorFactory, PersistentTaskBinding, ReceiptLog, RunnableTask, SavedRunnable,
    TaskActivationProof, TaskBindingDirectory, TaskBindingResolver, TaskLoadIdentity,
    TaskSubmissionShape, WorkerBoundaryAudit, WorkerKick, executor_claim_probe_asid_generation,
    process_leader_event_identity, restore_worker_vcpu_before_binding_publication,
    retire_failed_hvpatch_clone_authority,
};
use crate::compat::SyscallArgs;
use crate::trap::TrapError;
use carrick_kernel::dispatch::{DispatchOutcome, SyscallDispatcher, SyscallRequest};
use carrick_kernel::kernel::objects::{
    BlockedReason, ExecutionFailure, ExecutionGeneration, ExecutorId, MigratableTaskState,
    ThreadExecutionLease, ThreadExecutionState,
};
use carrick_kernel::kernel::scheduler::{
    CpuAffinity, ExecutorBinding, ExecutorKick, ExecutorKickToken, GuestCpuId, GuestCpuPolicy,
};
use carrick_kernel::kernel::{
    ClonePlan, Kernel, KernelContext, PreemptionDriverError, RootBootstrap, Scheduler,
    SchedulerError, SubmissionAuthority, ThreadKey,
};

#[derive(Clone)]
struct TestVcpuKick;

impl carrick_hal::VcpuKick for TestVcpuKick {
    fn kick(&self) {}
}

#[derive(Clone, Debug)]
struct ArmedTestVcpuKick {
    armed: Arc<AtomicBool>,
    notification: std::sync::mpsc::Sender<()>,
}

impl carrick_hal::VcpuKick for ArmedTestVcpuKick {
    fn kick(&self) {
        if self.armed.load(Ordering::Acquire) {
            let _ = self.notification.send(());
        }
    }
}

struct TestKickChannel {
    notification: std::sync::mpsc::Sender<()>,
    receiver: Option<std::sync::mpsc::Receiver<()>>,
}

fn test_hardware_kick(raw_vcpu_id: u64) -> super::ExactHardwareKick {
    super::ExactHardwareKick::new(
        Box::new(TestVcpuKick),
        raw_vcpu_id.max(1),
        super::current_owner_thread_port(),
    )
    .unwrap()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Syscalls(usize),
    /// Return `ExecutorExit::Syscall` on every boundary until
    /// `FakeBinding::syscall_loop_stop`'s flag is set, failing closed if its
    /// deadline elapses first.
    SyscallsUntilDone,
    /// Wait for a real `PreemptionDriver` kick (`need_resched`) when `wait_kick`
    /// is true, optionally arm `HOST_SLICE_REFRESH_BIT` on `slot` (mirroring
    /// EL1 `refresh_started_slice` after caught-signal delivery or
    /// `rt_sigreturn`), and return `exit` (`Syscall` or `Preempted`).
    SignalTransitionBoundary {
        slot: carrick_el1_abi::SlotId,
        wait_kick: bool,
        owe_refresh: bool,
        as_syscall: bool,
    },
    SetAffinity(GuestCpuId),
    /// Exits taken mid-EL1 (a stage-1 COW fault resolved), resumed in place.
    ResumeEl1(usize),
    ComputeUntilKick,
    ComputeUntilNotifiedKick,
    HostWait,
    Block,
    Yield,
    Preempt,
    Exit,
    FailRun,
    /// A run failure with a backend's exact text, as the HVF native service
    /// kills a worker (#2420).
    FailRunWith(&'static str),
    PanicRun,
    LoseLease,
    Invalid,
}

#[derive(Debug)]
struct DescendantPublication {
    child_thread: Arc<carrick_kernel::kernel::Thread>,
    child_generation: ExecutionGeneration,
    after_progress: usize,
    published: Option<std::sync::mpsc::Sender<()>>,
}

struct ZoneLoad {
    zone: &'static carrick_el1_abi::ZoneTables,
    entered: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}
impl std::fmt::Debug for ZoneLoad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneLoad").finish_non_exhaustive()
    }
}

struct TerminalDelegate(Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding>);

impl std::fmt::Debug for TerminalDelegate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalDelegate").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct FakeBinding {
    terminal_delegate: parking_lot::Mutex<Option<TerminalDelegate>>,
    drop_notification: parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    marker: u64,
    thread: parking_lot::Mutex<Option<Arc<carrick_kernel::kernel::Thread>>>,
    steps: parking_lot::Mutex<VecDeque<Step>>,
    load_fails: AtomicBool,
    zone_load: parking_lot::Mutex<Option<ZoneLoad>>,
    affinity_on_load: parking_lot::Mutex<Option<GuestCpuId>>,
    save_fails: AtomicBool,
    audit_fails: AtomicBool,
    entered: parking_lot::Mutex<Option<Arc<Barrier>>>,
    syscall_loop_stop: parking_lot::Mutex<Option<(Arc<AtomicBool>, Instant)>>,
    run_notification: parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    run_release: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    shutdown_kick_armed: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    resume: parking_lot::Mutex<Option<Arc<Barrier>>>,
    progress: AtomicUsize,
    host_wait_entered: parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    host_wait_release: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    load_identity: parking_lot::Mutex<Option<TaskLoadIdentity>>,
    required_continuation_sequence: parking_lot::Mutex<Option<u64>>,
    blocked_continuation:
        parking_lot::Mutex<Option<carrick_kernel::kernel::continuation::BlockedContinuation>>,
    blocked_vfork_activation: parking_lot::Mutex<Option<super::PreparedVforkChildActivation>>,
    terminal_settlement_notification: parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    descendant: parking_lot::Mutex<Option<DescendantPublication>>,
    pending_address_space_retirement:
        parking_lot::Mutex<Option<crate::hvpatch::PendingAddressSpaceRetirement>>,
    retire_detached_address_space_gate: parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    retire_detached_address_space_resume: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    retire_requires_materialized: AtomicBool,
    terminal_residency_retired: AtomicBool,
    reaped_settlements: AtomicUsize,
    residency: parking_lot::Mutex<super::residency::TaskCpuResidency>,
    residency_condvar: parking_lot::Condvar,
}

pub(crate) fn test_guest_cpu_state(marker: u64) -> GuestCpuState {
    GuestCpuState::from_aarch64_v1(Aarch64TaskCpuStateV1 {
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
        mm_generation: 1,
        asid_generation: 1,
    })
}

impl FakeBinding {
    fn new(marker: u64, steps: impl IntoIterator<Item = Step>) -> Arc<Self> {
        Arc::new(Self {
            terminal_delegate: parking_lot::Mutex::new(None),
            drop_notification: parking_lot::Mutex::new(None),
            marker,
            thread: parking_lot::Mutex::new(None),
            steps: parking_lot::Mutex::new(steps.into_iter().collect()),
            load_fails: AtomicBool::new(false),
            zone_load: parking_lot::Mutex::new(None),
            affinity_on_load: parking_lot::Mutex::new(None),
            save_fails: AtomicBool::new(false),
            audit_fails: AtomicBool::new(false),
            entered: parking_lot::Mutex::new(None),
            syscall_loop_stop: parking_lot::Mutex::new(None),
            run_notification: parking_lot::Mutex::new(None),
            run_release: parking_lot::Mutex::new(None),
            shutdown_kick_armed: parking_lot::Mutex::new(None),
            resume: parking_lot::Mutex::new(None),
            progress: AtomicUsize::new(0),
            host_wait_entered: parking_lot::Mutex::new(None),
            host_wait_release: parking_lot::Mutex::new(None),
            load_identity: parking_lot::Mutex::new(None),
            required_continuation_sequence: parking_lot::Mutex::new(None),
            blocked_continuation: parking_lot::Mutex::new(None),
            blocked_vfork_activation: parking_lot::Mutex::new(None),
            terminal_settlement_notification: parking_lot::Mutex::new(None),
            descendant: parking_lot::Mutex::new(None),
            pending_address_space_retirement: parking_lot::Mutex::new(None),
            retire_detached_address_space_gate: parking_lot::Mutex::new(None),
            retire_detached_address_space_resume: parking_lot::Mutex::new(None),
            retire_requires_materialized: AtomicBool::new(false),
            terminal_residency_retired: AtomicBool::new(false),
            reaped_settlements: AtomicUsize::new(0),
            residency: parking_lot::Mutex::new(super::residency::TaskCpuResidency::Materialized(
                test_guest_cpu_state(marker),
            )),
            residency_condvar: parking_lot::Condvar::new(),
        })
    }

    fn override_expected_abi(&self, abi: carrick_abi::LinuxGuestAbi) {
        self.load_identity
            .lock()
            .as_mut()
            .expect("installed load identity")
            .abi = abi;
    }

    fn override_expected_version(&self, version: u16) {
        self.load_identity
            .lock()
            .as_mut()
            .expect("installed load identity")
            .version = version;
    }

    fn override_expected_mm(&self, mm: carrick_kernel::kernel::MmId) {
        self.load_identity
            .lock()
            .as_mut()
            .expect("installed load identity")
            .mm = mm;
    }

    fn override_expected_asid_generation(&self, asid_generation: u64) {
        self.load_identity
            .lock()
            .as_mut()
            .expect("installed load identity")
            .asid_generation = asid_generation;
    }

    fn require_continuation_sequence(&self, sequence: u64) {
        *self.required_continuation_sequence.lock() = Some(sequence);
    }

    fn block_with_continuation(
        &self,
        continuation: carrick_kernel::kernel::continuation::BlockedContinuation,
    ) {
        *self.blocked_continuation.lock() = Some(continuation);
    }

    fn block_with_vfork_continuation(
        &self,
        continuation: carrick_kernel::kernel::continuation::BlockedContinuation,
        vfork_activation: super::PreparedVforkChildActivation,
    ) {
        *self.blocked_continuation.lock() = Some(continuation);
        *self.blocked_vfork_activation.lock() = Some(vfork_activation);
    }

    fn notify_on_terminal_settlement(&self, notification: std::sync::mpsc::Sender<()>) {
        *self.terminal_settlement_notification.lock() = Some(notification);
    }
}

impl Drop for FakeBinding {
    fn drop(&mut self) {
        if let Some(notification) = self.drop_notification.get_mut().take() {
            let _ = notification.send(());
        }
    }
}

impl PersistentTaskBinding for FakeBinding {
    fn load_identity(&self) -> TaskLoadIdentity {
        self.load_identity
            .lock()
            .expect("fake binding installed before publication")
    }

    fn validate_task_state(&self, state: &MigratableTaskState) -> Result<(), TrapError> {
        let Some(expected) = *self.required_continuation_sequence.lock() else {
            return Ok(());
        };
        let actual = match &state.cpu {
            GuestCpuState::Aarch64V1(state) => state
                .syscall_continuation
                .map(|continuation| continuation.sequence),
            GuestCpuState::X86_64V1(_) => None,
        };
        if actual != Some(expected) || expected == 0 {
            return Err(TrapError::Hypervisor(format!(
                "fake task continuation mismatch: expected {expected}, got {actual:?}"
            )));
        }
        Ok(())
    }

    fn after_terminal_settlement(&self) {
        if let Some(notification) = self.terminal_settlement_notification.lock().take() {
            notification
                .send(())
                .expect("publish fake terminal settlement");
        }
    }

    fn after_reaped_settlement(&self) {
        self.reaped_settlements.fetch_add(1, Ordering::SeqCst);
        if let Some(delegate) = self.terminal_delegate.lock().as_ref() {
            delegate.0.after_reaped_settlement();
        }
        self.after_terminal_settlement();
    }

    fn take_address_space_retirement(
        &self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        self.pending_address_space_retirement.lock().take()
    }

    fn retire_detached_address_space(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, TrapError> {
        if self.retire_requires_materialized.load(Ordering::SeqCst)
            && !self.terminal_residency_retired.load(Ordering::SeqCst)
            && !matches!(
                *self.residency.lock(),
                super::residency::TaskCpuResidency::Materialized(_)
            )
        {
            return Err(TrapError::Hypervisor(
                "root retired while still loaded on a persistent executor".to_owned(),
            ));
        }
        if let Some(gate) = self.retire_detached_address_space_gate.lock().take() {
            let _ = gate.send(());
        }
        if let Some(resume) = self.retire_detached_address_space_resume.lock().take() {
            let _ = resume.recv_timeout(std::time::Duration::from_secs(5));
        }
        Ok(root_ticket.map(crate::hvpatch::complete_root_for_test))
    }

    fn cpu_residency(&self) -> Option<super::residency::TaskCpuResidency> {
        (!self.terminal_residency_retired.load(Ordering::SeqCst))
            .then(|| self.residency.lock().clone())
    }

    fn set_cpu_residency(&self, residency: super::residency::TaskCpuResidency) {
        self.terminal_residency_retired
            .store(false, Ordering::SeqCst);
        *self.residency.lock() = residency;
        self.residency_condvar.notify_all();
    }

    fn clear_terminal_cpu_residency(&self) -> Result<(), TrapError> {
        self.terminal_residency_retired
            .store(true, Ordering::SeqCst);
        self.residency_condvar.notify_all();
        Ok(())
    }

    fn wait_for_materialized(&self, thread: ThreadKey) -> Result<Option<GuestCpuState>, TrapError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        for _ in 0..128 {
            {
                let guard = self.residency.lock();
                if let super::residency::TaskCpuResidency::Materialized(cpu) = &*guard {
                    return Ok(Some(cpu.clone()));
                }
            }
            std::hint::spin_loop();
        }
        let mut guard = self.residency.lock();
        loop {
            match &*guard {
                super::residency::TaskCpuResidency::Materialized(cpu) => {
                    return Ok(Some(cpu.clone()));
                }
                super::residency::TaskCpuResidency::Zone {
                    base,
                    record,
                    origin,
                } => {
                    return super::residency::materialize_zone(
                        base,
                        *record,
                        *origin,
                        carrick_hal::trap::ZoneRestoreSite::MaterializeAccessor,
                    )
                    .map(Some);
                }
                super::residency::TaskCpuResidency::Resident { .. } => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        panic!(
                            "cross-executor residency materialization timed out (> 1 s) for thread {:?}",
                            thread
                        );
                    }
                    let timeout = deadline - now;
                    let _ = self.residency_condvar.wait_for(&mut guard, timeout);
                }
            }
        }
    }
}

#[test]
fn exit_group_consumes_the_last_resident_entry_before_root_retirement() {
    let (process, context) = crate::hvpatch::process_context_for_tests(14_991);
    let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(context.kernel())));
    let factory = Arc::new(FakeFactory::default());
    factory
        .snapshot_after_exit_fails
        .store(true, Ordering::SeqCst);
    let binding = FakeBinding::new(99, [Step::Exit]);
    binding
        .retire_requires_materialized
        .store(true, Ordering::SeqCst);
    let tid = ThreadId::from_guest_supplied_tid(context.thread().key().tid.raw());
    let pending = process
        .begin_address_space_retirement(0, tid, None)
        .unwrap();
    *binding.pending_address_space_retirement.lock() = Some(pending);
    factory.install(&context, Arc::clone(&binding));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let generation = publish(&context, 99);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);
    pool.wait_for_event(
        |event| matches!(event, ExecutorPoolEvent::Saved { .. }),
        Duration::from_secs(5),
    )
    .expect("terminal root saved before retirement");
    pool.shutdown()
        .expect("terminal record was retired without replaying entry completion");
    assert_eq!(factory.snapshot_count.load(Ordering::SeqCst), 0);
    assert!(binding.cpu_residency().is_none());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BackendEventKind {
    Create,
    Destroy,
    Load,
    Save,
    SaveComplete,
    Run,
    Audit,
    Invalidate,
}

#[derive(Clone, Debug)]
struct BackendEvent {
    kind: BackendEventKind,
    executor: ExecutorId,
    host_thread: HostThreadId,
    task: Option<(ThreadKey, ExecutionGeneration)>,
}

/// One recorded `(ttbr0, ttbr1, asid, tls, sp_el1)` row observed by the
/// fake backend when a task loads onto an executor.
type InheritedStateRow = (u64, u64, u64, u64, u64);

type FixtureIdleWords = (
    carrick_el1_abi::SlotId,
    Option<carrick_el1_abi::RecordId>,
    u64,
);

struct FixtureRetainedIdleSlot(FixtureIdleWords);

impl super::RetainedIdleSlot for FixtureRetainedIdleSlot {
    fn proof_words(&self) -> FixtureIdleWords {
        self.0
    }
}

type NativeTerminalIdleEntry = Box<dyn FnOnce() -> Result<FixtureIdleWords, TrapError> + Send>;

/// An authenticated root exit status and its exiting MM.
type IdleRootExit = (
    carrick_sched_core::process::TerminationStatus,
    carrick_core_abi::ExecutionBinding,
);

/// The authenticated execution EL1 publishes for `context`'s thread
/// (`publish_identity`: task key = tid, thread generation = serial).
pub(super) fn exit_binding(context: &KernelContext) -> carrick_core_abi::ExecutionBinding {
    let key = context.thread().key();
    carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(
            carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
        ),
        generation: carrick_core_abi::SnapshotGeneration::INITIAL,
        mm: context.shared().mm().id().entry_key(),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(key.serial.raw()),
    }
}

#[derive(Default)]
struct FakeIdleKickState {
    armed: bool,
    kicked: bool,
    arm_count: usize,
    disarm_count: usize,
    wait_count: usize,
}

#[derive(Clone, Default)]
struct FakeIdleKick(Arc<(parking_lot::Mutex<FakeIdleKickState>, parking_lot::Condvar)>);

impl FakeIdleKick {
    fn snapshot(&self) -> (bool, usize, usize, usize) {
        let state = self.0.0.lock();
        (
            state.armed,
            state.arm_count,
            state.disarm_count,
            state.wait_count,
        )
    }

    fn wait_count(&self) -> usize {
        self.0.0.lock().wait_count
    }
}

impl carrick_hal::VcpuKick for FakeIdleKick {
    fn kick(&self) {
        let mut state = self.0.0.lock();
        if state.armed {
            state.kicked = true;
            self.0.1.notify_all();
        }
    }
}

struct FakeIdleWatchdog;

impl carrick_hal::CarrierWatchdog for FakeIdleWatchdog {
    fn start() -> Self {
        Self
    }

    fn during_guest<T>(&self, run: impl FnOnce() -> T) -> T {
        run()
    }

    fn expired(&self) -> bool {
        false
    }
}

struct FakeIdleCpu {
    arm_cell: carrick_hal::ArmCell,
}

impl FakeIdleCpu {
    fn new() -> Self {
        Self {
            arm_cell: carrick_hal::ArmCell::new(),
        }
    }
}

impl carrick_hal::CarrierCpu for FakeIdleCpu {
    type Image = ();
    type Reg = ();
    type SysReg = ();
    type Kick = FakeIdleKick;
    type Watchdog = FakeIdleWatchdog;
    type Exit = ();

    fn for_current_thread_kick() -> FakeIdleKick {
        FakeIdleKick::default()
    }

    fn read_image(&self) -> Result<(), TrapError> {
        Ok(())
    }

    fn write_image(&mut self, (): &()) -> Result<(), TrapError> {
        Ok(())
    }

    fn arm_cell(&self) -> &carrick_hal::ArmCell {
        &self.arm_cell
    }

    fn run(&mut self, entry: carrick_hal::ArmedEntry<'_, FakeIdleKick>) -> Result<(), TrapError> {
        let (lock, cvar) = &*entry.kick().0;
        let mut state = lock.lock();
        state.wait_count += 1;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !state.kicked && !carrick_hal::vcpu_run::current_shutdown_requested() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(TrapError::Hypervisor(
                    "lost wakeup in guest idle wait".into(),
                ));
            }
            let _ = cvar.wait_for(&mut state, remaining);
        }
        Ok(())
    }

    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn arm_run_kick(
        &mut self,
        kick: &FakeIdleKick,
        _: carrick_hal::KickCustody,
    ) -> Result<(), TrapError> {
        let mut state = kick.0.0.lock();
        state.armed = true;
        state.kicked = false;
        state.arm_count += 1;
        Ok(())
    }

    fn disarm_run_kick(kick: &FakeIdleKick, _: carrick_hal::KickCustody) {
        let mut state = kick.0.0.lock();
        state.armed = false;
        state.kicked = false;
        state.disarm_count += 1;
    }

    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        None
    }

    fn get_reg(&self, (): ()) -> Result<u64, TrapError> {
        Ok(0)
    }

    fn read_sys_reg(&self, (): ()) -> Result<u64, TrapError> {
        Ok(0)
    }

    fn write_sys_reg(&mut self, (): (), _: u64) -> Result<(), TrapError> {
        Ok(())
    }
}

type ZoneIdleCallback = Arc<parking_lot::Mutex<Box<dyn FnMut() + Send>>>;

#[derive(Clone, Default)]
struct FakeFactory {
    /// One authenticated root exit the idle vCPU receives with no host task
    /// loaded, as the HVF backend reports `Aarch64Exit::NativeRootExit` from
    /// its idle entry. Physical entry is the only thing substituted.
    idle_root_exit: Option<Arc<parking_lot::Mutex<Option<IdleRootExit>>>>,
    native_terminal_entry: Option<Arc<parking_lot::Mutex<Option<NativeTerminalIdleEntry>>>>,
    native_services: Option<Arc<parking_lot::Mutex<carrick_el1_linux::native_process_runtime::host_test_support::NativeServiceCapacityFixture>>>,
    native_progress: Option<std::sync::mpsc::Sender<usize>>,
    armed_idle: Option<(Option<carrick_el1_abi::SlotId>, FakeIdleKick)>,
    zone_idle_entry: Option<(carrick_el1_abi::SlotId, ZoneIdleCallback)>,
    idle_waits_at_load: Arc<parking_lot::Mutex<Vec<usize>>>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    topology: Option<Arc<carrick_vmm_hvf::trap::VcpuTopologyTestFixture>>,
    bindings: Arc<parking_lot::Mutex<BTreeMap<ThreadKey, Arc<FakeBinding>>>>,
    authorities:
        Arc<parking_lot::Mutex<BTreeMap<(ThreadKey, ExecutionGeneration), SubmissionAuthority>>>,
    scheduler: Arc<parking_lot::Mutex<std::sync::Weak<Scheduler>>>,
    events: Arc<parking_lot::Mutex<Vec<BackendEvent>>>,
    create_calls: Arc<AtomicUsize>,
    fail_create_call: Arc<AtomicUsize>,
    panic_initial_audit_call: Arc<AtomicUsize>,
    initial_audit_gate: Arc<parking_lot::Mutex<Option<Arc<Barrier>>>>,
    fail_invalidation_generation: Arc<AtomicU64>,
    invalidation_gate: Arc<parking_lot::Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    invalidation_resume: Arc<parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    fail_hardware_kick: Arc<AtomicBool>,
    /// The IPC authority to sample at each dormant cancellation, and whether
    /// its guest had been recorded as stopped by then.
    stop_probe: Arc<parking_lot::Mutex<Option<Arc<carrick_kernel::el1_ipc::HostIpc>>>>,
    stopped_at_cancel: Arc<parking_lot::Mutex<Vec<bool>>>,
    notify_hardware_kicks: Arc<AtomicBool>,
    hardware_kicks_armed: Arc<AtomicBool>,
    hardware_kick_channels: Arc<parking_lot::Mutex<BTreeMap<ExecutorId, TestKickChannel>>>,
    drift_hardware_on_load: Arc<AtomicBool>,
    hardware_vcpu_offset: Arc<AtomicU64>,
    owner_dirty_mode: Arc<AtomicUsize>,
    owner_dirty_fds: Arc<parking_lot::Mutex<Vec<(i32, i32)>>>,
    destroy_mode: Arc<AtomicUsize>,
    snapshot_count: Arc<AtomicUsize>,
    snapshot_after_exit_fails: Arc<AtomicBool>,
    overlay_count: Arc<AtomicUsize>,
    concurrent_loads: Arc<parking_lot::Mutex<BTreeSet<(ThreadKey, ExecutionGeneration)>>>,
    inherited_state: Arc<parking_lot::Mutex<Vec<InheritedStateRow>>>,
    retired_bindings: Arc<parking_lot::Mutex<Vec<(ThreadKey, ExecutionGeneration)>>>,
    directory: Arc<
        parking_lot::Mutex<
            Option<Arc<TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding>>>,
        >,
    >,
}

impl FakeFactory {
    fn install(&self, context: &KernelContext, binding: Arc<FakeBinding>) {
        let mm = context.shared().mm().id();
        *binding.load_identity.lock() = Some(TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm,
            asid_generation: mm.raw(),
        });
        *binding.thread.lock() = Some(Arc::clone(context.thread()));
        self.bindings.lock().insert(context.thread().key(), binding);
    }

    fn install_directory(
        &self,
        directory: Arc<TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding>>,
    ) {
        *self.directory.lock() = Some(directory);
    }

    fn record(
        &self,
        kind: BackendEventKind,
        executor: ExecutorId,
        task: Option<(ThreadKey, ExecutionGeneration)>,
    ) {
        self.events.lock().push(BackendEvent {
            kind,
            executor,
            host_thread: thread::current().id(),
            task,
        });
    }
}

impl TaskBindingResolver<FakeBinding> for FakeFactory {
    fn install_scheduler(self: &Arc<Self>, scheduler: &Arc<Scheduler>) -> Result<(), TrapError> {
        *self.scheduler.lock() = Arc::downgrade(scheduler);
        scheduler
            .install_generation_observer(Arc::clone(self)
                as Arc<dyn carrick_kernel::kernel::scheduler::SchedulerGenerationObserver>)
            .map_err(|error| TrapError::Hypervisor(error.to_string()))
    }

    fn resolve(
        &self,
        thread: ThreadKey,
        _generation: ExecutionGeneration,
    ) -> Result<Arc<FakeBinding>, TrapError> {
        self.bindings
            .lock()
            .get(&thread)
            .cloned()
            .ok_or_else(|| TrapError::Hypervisor(format!("missing fake binding for {thread:?}")))
    }

    fn retire(&self, thread: ThreadKey, generation: ExecutionGeneration) {
        if let Some(dir) = self.directory.lock().as_ref() {
            dir.retire(thread, generation);
        }
        self.authorities.lock().remove(&(thread, generation));
        self.retired_bindings.lock().push((thread, generation));
    }

    fn cancel_dormant(
        &self,
        scheduler: &Scheduler,
        failure: ExecutionFailure,
    ) -> Result<usize, TrapError> {
        if let Some(ipc) = self.stop_probe.lock().as_ref() {
            self.stopped_at_cancel
                .lock()
                .push(ipc.region().guest_stopped());
        }
        if let Some(dir) = self.directory.lock().as_ref() {
            dir.cancel_dormant(scheduler, failure)
        } else {
            let candidates: Vec<_> = self.authorities.lock().keys().copied().collect();
            let mut cancelled = 0usize;
            for (thread, generation) in candidates {
                if scheduler
                    .fail_blocked_exact(thread, generation, failure)
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?
                {
                    self.authorities.lock().remove(&(thread, generation));
                    cancelled += 1;
                }
            }
            Ok(cancelled)
        }
    }

    fn take_submission_authority(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Option<SubmissionAuthority> {
        self.authorities.lock().remove(&(thread, generation))
    }

    fn restore_submission_authority(
        &self,
        authority: SubmissionAuthority,
    ) -> Result<(), SubmissionAuthority> {
        let key = (authority.thread_key(), authority.generation());
        let mut authorities = self.authorities.lock();
        if authorities.contains_key(&key) {
            return Err(authority);
        }
        authorities.insert(key, authority);
        Ok(())
    }

    fn publish_test_root(
        &self,
        scheduler: &Scheduler,
        thread: Arc<carrick_kernel::kernel::Thread>,
        authority: SubmissionAuthority,
    ) -> Result<(), SchedulerError> {
        let key = (authority.thread_key(), authority.generation());
        let mut authorities = self.authorities.lock();
        if authorities.contains_key(&key) {
            return Err(carrick_kernel::kernel::RunQueueError::SubmissionRejected.into());
        }
        authority.publish(scheduler, thread)?;
        authorities.insert(key, authority);
        Ok(())
    }

    fn publish_test_descendant(
        &self,
        scheduler: &Scheduler,
        parent: &SubmissionAuthority,
        thread: Arc<carrick_kernel::kernel::Thread>,
        generation: ExecutionGeneration,
    ) -> Result<(), TrapError> {
        let authority = parent
            .admit_descendant(thread.key(), generation)
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        self.publish_test_root(scheduler, thread, authority)
            .map_err(|error| TrapError::Hypervisor(error.to_string()))
    }
}

impl carrick_kernel::kernel::scheduler::SchedulerGenerationObserver for FakeFactory {
    fn transition(
        &self,
        thread: ThreadKey,
        predecessor: ExecutionGeneration,
        successor: ExecutionGeneration,
        kind: carrick_kernel::kernel::scheduler::SchedulerGenerationTransition,
    ) -> Result<(), carrick_kernel::kernel::RunQueueError> {
        let Some(scheduler) = self.scheduler.lock().upgrade() else {
            return Err(carrick_kernel::kernel::RunQueueError::Closed);
        };
        let mut authorities = self.authorities.lock();
        let Some(authority) = authorities.remove(&(thread, predecessor)) else {
            return Ok(());
        };
        if kind == carrick_kernel::kernel::scheduler::SchedulerGenerationTransition::Terminal {
            return Ok(());
        }
        if authorities.contains_key(&(thread, successor)) {
            return Err(carrick_kernel::kernel::RunQueueError::SubmissionRejected);
        }
        let authority =
            if kind == carrick_kernel::kernel::scheduler::SchedulerGenerationTransition::Blocked {
                authority
                    .park_exact(&scheduler, predecessor, successor)
                    .map_err(|(error, _authority)| error)?
            } else if authority.is_active() {
                authority
                    .rollover_exact(&scheduler, thread, predecessor, thread, successor)
                    .map_err(|(error, _authority)| error)?
            } else {
                authority
                    .reactivate_exact(&scheduler, predecessor, successor)
                    .map_err(|(error, _authority)| error)?
            };
        authorities.insert((thread, successor), authority);
        Ok(())
    }
}

struct FakeExecutor {
    id: ExecutorId,
    factory: FakeFactory,
    owner: HostThreadId,
    create_call: usize,
    current: Option<(ThreadKey, ExecutionGeneration, Arc<FakeBinding>)>,
    owner_dirty_cleanup: Option<Box<dyn FnOnce()>>,
    credentials: u64,
    restart_state: u64,
    mailbox: u64,
    tls: u64,
    user_ns: u64,
    system_ns: u64,
    residency_generation: super::residency::ResidencyGeneration,
    resident_task: Option<(ThreadKey, ExecutionGeneration, Arc<FakeBinding>)>,
    exit_seen: bool,
    idle_slot: Option<carrick_el1_abi::SlotId>,
    retained_idle_zone: Option<&'static carrick_el1_abi::ZoneTables>,
    idle_entry: Option<Box<dyn FnOnce()>>,
    idle_cpu: FakeIdleCpu,
    idle_armed: Option<carrick_hal::ArmedKick<FakeIdleCpu>>,
}

struct BoundaryAuditProbe;

#[test]
fn backends_without_a_physical_idle_lane_do_not_advertise_one() {
    assert!(!BoundaryAuditProbe.has_physical_idle_lane());
}

#[derive(Debug)]
struct MaliciousBinding {
    identity: TaskLoadIdentity,
    entered: Arc<Barrier>,
    resume: Arc<Barrier>,
}

impl PersistentTaskBinding for MaliciousBinding {
    fn load_identity(&self) -> TaskLoadIdentity {
        self.identity
    }

    fn validate_task_state(&self, _state: &MigratableTaskState) -> Result<(), TrapError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MaliciousFactory {
    bindings: parking_lot::Mutex<BTreeMap<ThreadKey, Arc<MaliciousBinding>>>,
    authorities:
        parking_lot::Mutex<BTreeMap<(ThreadKey, ExecutionGeneration), SubmissionAuthority>>,
}

impl MaliciousFactory {
    fn install(&self, context: &KernelContext, entered: Arc<Barrier>, resume: Arc<Barrier>) {
        let mm = context.shared().mm().id();
        self.bindings.lock().insert(
            context.thread().key(),
            Arc::new(MaliciousBinding {
                identity: TaskLoadIdentity {
                    abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    version: 1,
                    mm,
                    asid_generation: mm.raw(),
                },
                entered,
                resume,
            }),
        );
    }
}

impl TaskBindingResolver<MaliciousBinding> for MaliciousFactory {
    fn resolve(
        &self,
        thread: ThreadKey,
        _generation: ExecutionGeneration,
    ) -> Result<Arc<MaliciousBinding>, TrapError> {
        self.bindings
            .lock()
            .get(&thread)
            .cloned()
            .ok_or_else(|| TrapError::Hypervisor("missing malicious binding".to_owned()))
    }

    fn take_submission_authority(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Option<SubmissionAuthority> {
        self.authorities.lock().remove(&(thread, generation))
    }

    fn restore_submission_authority(
        &self,
        authority: SubmissionAuthority,
    ) -> Result<(), SubmissionAuthority> {
        let key = (authority.thread_key(), authority.generation());
        let mut authorities = self.authorities.lock();
        if authorities.contains_key(&key) {
            return Err(authority);
        }
        authorities.insert(key, authority);
        Ok(())
    }

    fn publish_test_root(
        &self,
        scheduler: &Scheduler,
        thread: Arc<carrick_kernel::kernel::Thread>,
        authority: SubmissionAuthority,
    ) -> Result<(), SchedulerError> {
        let key = (authority.thread_key(), authority.generation());
        let mut authorities = self.authorities.lock();
        if authorities.contains_key(&key) {
            return Err(carrick_kernel::kernel::RunQueueError::SubmissionRejected.into());
        }
        authority.publish(scheduler, thread)?;
        authorities.insert(key, authority);
        Ok(())
    }

    fn retire(&self, thread: ThreadKey, generation: ExecutionGeneration) {
        self.authorities.lock().remove(&(thread, generation));
    }
}

struct MaliciousExecutor {
    id: ExecutorId,
    current: Option<Arc<MaliciousBinding>>,
}

impl PersistentExecutorFactory for MaliciousFactory {
    type Executor = MaliciousExecutor;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        let executor = registration.id();
        Ok(MaliciousExecutor {
            id: executor,
            current: None,
        })
    }
}

impl PersistentExecutor for MaliciousExecutor {
    type TaskBinding = MaliciousBinding;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        task.validate_for_load()?;
        self.current = Some(Arc::clone(task.binding()));
        Ok(())
    }

    fn run_until_boundary(
        &mut self,
        _need_resched: &AtomicBool,
        _submission: &mut super::ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let binding = self.current.as_ref().expect("malicious binding loaded");
        binding.entered.wait();
        binding.resume.wait();
        Err(TrapError::Hypervisor(
            "malicious backend retains binding through failure".to_owned(),
        ))
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        ExecutorCpuReceipt::default()
    }

    fn hardware_kick(&self) -> Result<super::ExactHardwareKick, TrapError> {
        Ok(test_hardware_kick(u64::from(self.id.raw_for_probe())))
    }

    fn save(&mut self, lease: ThreadExecutionLease) -> Result<SavedRunnable, ExecutorSaveError> {
        Err(ExecutorSaveError::new(
            TrapError::Hypervisor("malicious executor cannot save".to_owned()),
            lease,
        ))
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
        drop(self.current);
        Ok(())
    }
}

impl PersistentExecutor for BoundaryAuditProbe {
    type TaskBinding = FakeBinding;

    fn load(&mut self, _task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        panic!("audit-only backend cannot load a task")
    }

    fn run_until_boundary(
        &mut self,
        _need_resched: &AtomicBool,
        _submission: &mut super::ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        panic!("audit-only backend cannot run a task")
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        panic!("audit-only backend has no CPU receipt")
    }

    fn hardware_kick(&self) -> Result<super::ExactHardwareKick, TrapError> {
        panic!("audit-only backend has no hardware kick")
    }

    fn save(&mut self, _lease: ThreadExecutionLease) -> Result<SavedRunnable, ExecutorSaveError> {
        panic!("audit-only backend cannot save a task")
    }

    fn invalidate_asid(
        &mut self,
        _generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        panic!("audit-only backend cannot invalidate an ASID")
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn destroy(self) -> Result<(), TrapError> {
        Ok(())
    }
}

impl PersistentExecutorFactory for FakeFactory {
    type Executor = FakeExecutor;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if let Some(topology) = &self.topology {
            topology.admit_create().map_err(TrapError::Hypervisor)?;
        }
        let executor = registration.id();
        let call = self.create_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.record(BackendEventKind::Create, executor, None);
        if self.fail_create_call.load(Ordering::SeqCst) == call {
            return Err(TrapError::Hypervisor("injected create failure".to_owned()));
        }
        Ok(FakeExecutor {
            id: executor,
            factory: self.clone(),
            owner: thread::current().id(),
            create_call: call,
            current: None,
            owner_dirty_cleanup: None,
            credentials: 0,
            restart_state: 0,
            mailbox: 0,
            tls: 0,
            user_ns: 0,
            system_ns: 0,
            residency_generation: super::residency::ResidencyGeneration::INITIAL,
            resident_task: None,
            exit_seen: false,
            idle_slot: self
                .armed_idle
                .as_ref()
                .and_then(|(slot, _)| *slot)
                .or_else(|| self.zone_idle_entry.as_ref().map(|(slot, _)| *slot)),
            // A physical armed-idle seat has no process-global zone slot: like
            // the CPL0 peer it proves idle from its own retained zone region.
            retained_idle_zone: matches!(self.armed_idle, Some((None, _)))
                .then(crate::vcpu_loop::tests::TestOwnerZonePortal::new_zone_only),
            idle_entry: None,
            idle_cpu: FakeIdleCpu::new(),
            idle_armed: None,
        })
    }
}

impl PersistentExecutor for FakeExecutor {
    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        self.idle_slot
    }

    type TaskBinding = FakeBinding;

    fn has_physical_idle_lane(&self) -> bool {
        matches!(self.factory.armed_idle, Some((None, _)))
            || self.factory.native_services.is_some()
            || self.factory.native_terminal_entry.is_some()
            || self.factory.idle_root_exit.is_some()
    }

    fn arm_guest_idle(&mut self) -> Result<(), TrapError> {
        if let Some((_, ref idle_kick)) = self.factory.armed_idle {
            self.idle_armed = None;
            self.idle_armed = Some(carrick_hal::ArmedKick::arm(&mut self.idle_cpu, idle_kick)?);
        }
        Ok(())
    }

    fn disarm_guest_idle(&mut self) {
        self.idle_armed = None;
    }

    fn wait_in_guest(&mut self) -> Result<super::GuestIdleExit, TrapError> {
        if self.factory.armed_idle.is_some() {
            let armed = self.idle_armed.as_ref().ok_or(TrapError::ArmedKickRefused(
                carrick_hal::ArmRefusal::Unarmed,
            ))?;
            armed.run(&mut self.idle_cpu)?;
            if let Some(zone) = self.retained_idle_zone {
                // The physical seat's stopped occupancy words, read from its
                // real retained zone and authenticated by the shared issuer.
                let slot = carrick_el1_abi::SlotId::new(0);
                return super::SettledIdleSlot::admit_source(super::IdleProofSource::Retained(
                    Box::new(FixtureRetainedIdleSlot((
                        slot,
                        zone.slot(slot).current(),
                        zone.installed_space(slot),
                    ))),
                ));
            }
            return Ok(super::GuestIdleExit::Idle(super::SettledIdleSlot::admit(
                self.idle_slot,
            )?));
        }
        if let Some((status, binding)) = self
            .factory
            .idle_root_exit
            .as_ref()
            .and_then(|exit| exit.lock().take())
        {
            // The production constructor: the crossing's slot gives up the
            // exiting space EL1 left installed on it.
            let Some(slot) = self.idle_slot else {
                return Err(TrapError::Hypervisor(
                    "an idle root exit crosses on a zone slot".to_owned(),
                ));
            };
            return Ok(super::GuestIdleExit::RootExit(super::IdleRootExit::settle(
                slot,
                status,
                binding,
                || Ok(()),
            )?));
        }
        if let Some(entry) = self
            .factory
            .native_terminal_entry
            .as_ref()
            .and_then(|entry| entry.lock().take())
        {
            let words = entry()?;
            return super::SettledIdleSlot::admit_source(super::IdleProofSource::Retained(
                Box::new(FixtureRetainedIdleSlot(words)),
            ));
        }
        if let Some((slot, ref handler)) = self.factory.zone_idle_entry {
            (handler.lock())();
            return Ok(super::GuestIdleExit::Idle(super::SettledIdleSlot::admit(
                Some(slot),
            )?));
        }
        if let Some(entry) = self.idle_entry.take() {
            entry();
            return Ok(super::GuestIdleExit::Idle(super::SettledIdleSlot::admit(
                self.idle_slot,
            )?));
        }
        if let Some((slot, zone)) = self.idle_slot.zip(carrick_el1_abi::zone_tables())
            && (zone.head_needs_host(slot) || zone.slot(slot).queued() != 0)
        {
            return Ok(super::GuestIdleExit::Idle(super::SettledIdleSlot::admit(
                self.idle_slot,
            )?));
        }
        let Some(native) = &self.factory.native_services else {
            return Ok(super::GuestIdleExit::Unsupported);
        };
        let progress = {
            let mut native = native.lock();
            native
                .park_next()
                .map(|progress| (progress, native.idle_proof_words()))
        };
        if let Some((progress, words)) = progress {
            self.factory
                .native_progress
                .as_ref()
                .unwrap()
                .send(progress)
                .unwrap();
            // The real ring owner has parked and transferred the ticket to
            // the external fixture. Authenticate its real retained zone slot
            // through the single shared idle proof issuer before releasing
            // this worker.
            super::SettledIdleSlot::admit_source(super::IdleProofSource::Retained(Box::new(
                FixtureRetainedIdleSlot(words),
            )))
        } else {
            Ok(super::GuestIdleExit::Unsupported)
        }
    }

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        assert_eq!(thread::current().id(), self.owner);
        if let Some((_, ref idle_kick)) = self.factory.armed_idle {
            self.factory
                .idle_waits_at_load
                .lock()
                .push(idle_kick.wait_count());
        }
        self.exit_seen = false;
        task.validate_for_load()?;
        let key = (task.thread_key(), task.generation());
        assert_eq!(task.lease().generation(), task.generation());
        assert_eq!(task.lease().executor(), self.id);
        if !self.factory.concurrent_loads.lock().insert(key) {
            return Err(TrapError::Hypervisor("concurrent double-load".to_owned()));
        }
        let binding = Arc::clone(task.binding());
        if let Some(load) = binding.zone_load.lock().take() {
            load.entered.send(()).unwrap();
            load.resume.recv_timeout(Duration::from_secs(5)).unwrap();
            match binding.cpu_residency() {
                Some(super::residency::TaskCpuResidency::Zone {
                    base,
                    record,
                    origin,
                }) => {
                    let result = super::residency::materialize_zone_at(
                        load.zone,
                        &base,
                        record,
                        origin,
                        carrick_hal::trap::ZoneRestoreSite::DirectLoad,
                    );
                    if result.is_err() {
                        self.factory.concurrent_loads.lock().remove(&key);
                    }
                    result?;
                }
                // A retired terminal residency restores no zone continuation,
                // as the production load of a cleared residency.
                None => {}
                Some(_) => panic!("zone continuation"),
            }
        }
        if binding.load_fails.load(Ordering::SeqCst) {
            self.factory.concurrent_loads.lock().remove(&key);
            return Err(TrapError::Hypervisor("injected load failure".to_owned()));
        }
        self.factory.inherited_state.lock().push((
            binding.marker,
            self.credentials,
            self.restart_state,
            self.mailbox,
            self.tls,
        ));
        self.credentials = binding.marker + 1;
        self.restart_state = binding.marker + 2;
        self.mailbox = binding.marker + 3;
        self.tls = binding.marker + 4;
        self.current = Some((key.0, key.1, Arc::clone(&binding)));
        if self.factory.drift_hardware_on_load.load(Ordering::SeqCst) {
            self.factory.hardware_vcpu_offset.store(1, Ordering::SeqCst);
        }
        self.factory
            .record(BackendEventKind::Load, self.id, Some(key));
        if let Some(cpu) = binding.affinity_on_load.lock().take() {
            binding
                .thread
                .lock()
                .as_ref()
                .expect("installed thread")
                .set_affinity(CpuAffinity::single(cpu));
        }
        let initial_residency = task.binding().cpu_residency();
        let matches_thread_token = match initial_residency {
            Some(super::residency::TaskCpuResidency::Resident {
                executor,
                generation,
            }) => executor == self.id && generation == self.residency_generation,
            _ => false,
        };
        let is_same_resident = match self.resident_task.take() {
            Some((res_thread, _res_gen, res_binding)) => {
                if res_thread == key.0 && matches_thread_token {
                    self.resident_task = Some((res_thread, _res_gen, res_binding));
                    true
                } else if res_thread == key.0 {
                    self.residency_generation = self.residency_generation.next();
                    false
                } else {
                    self.factory.snapshot_count.fetch_add(1, Ordering::SeqCst);
                    let state = test_guest_cpu_state(res_binding.marker);
                    res_binding
                        .set_cpu_residency(super::residency::TaskCpuResidency::Materialized(state));
                    self.residency_generation = self.residency_generation.next();
                    false
                }
            }
            None => false,
        };
        let _materialized_cpu = match initial_residency {
            Some(super::residency::TaskCpuResidency::Resident { executor, .. })
                if executor != self.id =>
            {
                if let Some(scheduler) = self.factory.scheduler.lock().upgrade() {
                    scheduler.request_residency_flush(executor);
                }
                task.binding().wait_for_materialized(task.thread_key())?
            }
            Some(super::residency::TaskCpuResidency::Materialized(cpu)) => Some(cpu),
            _ => None,
        };
        if is_same_resident {
            self.resident_task.take();
        } else {
            self.factory.overlay_count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    fn run_until_boundary(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut super::ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let _entry = carrick_hal::vcpu_run::PhysicalRunEntry::current();
        assert_eq!(thread::current().id(), self.owner);
        let (thread, generation, binding) = self.current.as_ref().expect("loaded task");
        self.factory
            .record(BackendEventKind::Run, self.id, Some((*thread, *generation)));
        binding.progress.fetch_add(1, Ordering::SeqCst);
        if let Some(notification) = binding.run_notification.lock().take() {
            let _ = notification.send(());
        }
        if let Some(release) = binding.run_release.lock().take() {
            release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|error| TrapError::Hypervisor(format!("fake run release: {error}")))?;
        }
        if let Some(gate) = binding.entered.lock().take() {
            gate.wait();
        }
        if let Some(gate) = binding.resume.lock().take() {
            gate.wait();
        }
        let should_publish = binding
            .descendant
            .lock()
            .as_ref()
            .is_some_and(|publication| {
                binding.progress.load(Ordering::SeqCst) >= publication.after_progress
            });
        if should_publish {
            let publication = binding
                .descendant
                .lock()
                .take()
                .expect("ready descendant publication");
            submission
                .publish_test_descendant(
                    Arc::clone(&publication.child_thread),
                    publication.child_generation,
                )
                .expect("publish descendant during closing");
            if let Some(published) = publication.published {
                published.send(()).expect("publish descendant receipt");
            }
        }
        let step = {
            let mut steps = binding.steps.lock();
            let step = steps.pop_front().unwrap_or(Step::Exit);
            match step {
                Step::Syscalls(remaining) if remaining > 1 => {
                    steps.push_front(Step::Syscalls(remaining - 1));
                    Step::Syscalls(remaining)
                }
                Step::ResumeEl1(remaining) if remaining > 1 => {
                    steps.push_front(Step::ResumeEl1(remaining - 1));
                    Step::ResumeEl1(remaining)
                }
                other => other,
            }
        };
        self.user_ns = self.user_ns.saturating_add(7_000);
        self.system_ns = self.system_ns.saturating_add(3_000);
        match step {
            Step::Syscalls(_) => Ok(ExecutorExit::Syscall),
            Step::SyscallsUntilDone => {
                let (done, deadline) = binding
                    .syscall_loop_stop
                    .lock()
                    .as_ref()
                    .map(|(flag, deadline)| (Arc::clone(flag), *deadline))
                    .expect("SyscallsUntilDone requires syscall_loop_stop");
                if done.load(Ordering::Acquire) {
                    self.exit_seen = true;
                    Ok(ExecutorExit::Exited)
                } else if Instant::now() >= deadline {
                    Err(TrapError::Hypervisor(
                        "fake syscall leader was never preempted".to_owned(),
                    ))
                } else {
                    binding.steps.lock().push_front(Step::SyscallsUntilDone);
                    thread::yield_now();
                    Ok(ExecutorExit::Syscall)
                }
            }
            Step::SignalTransitionBoundary {
                slot,
                wait_kick,
                owe_refresh,
                as_syscall,
            } => {
                if wait_kick {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !need_resched.load(Ordering::Acquire) && Instant::now() < deadline {
                        binding.progress.fetch_add(1, Ordering::Relaxed);
                        thread::yield_now();
                    }
                    if !need_resched.load(Ordering::Acquire) {
                        return Err(TrapError::Hypervisor(
                            "fake signal-transition task was never kicked".to_owned(),
                        ));
                    }
                }
                if owe_refresh && let Some(zone) = carrick_kernel::el1_zone::zone() {
                    zone.owe_host_slice_refresh(slot);
                }
                Ok(if as_syscall {
                    ExecutorExit::Syscall
                } else {
                    ExecutorExit::Preempted
                })
            }
            Step::SetAffinity(cpu) => {
                binding
                    .thread
                    .lock()
                    .as_ref()
                    .expect("installed thread")
                    .set_affinity(CpuAffinity::single(cpu));
                Ok(ExecutorExit::Syscall)
            }
            Step::ResumeEl1(_) => Ok(ExecutorExit::ResumeEl1),
            Step::HostWait => {
                let guard = submission.begin_host_wait()?;
                binding
                    .host_wait_entered
                    .lock()
                    .take()
                    .expect("entry sender")
                    .send(())
                    .expect("host wait entered");
                let release = binding
                    .host_wait_release
                    .lock()
                    .take()
                    .expect("release receiver");
                release
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|error| {
                        TrapError::Hypervisor(format!("host wait release: {error}"))
                    })?;
                drop(guard);
                Ok(ExecutorExit::Exited)
            }
            Step::ComputeUntilKick => {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !need_resched.load(Ordering::Acquire) && Instant::now() < deadline {
                    binding.progress.fetch_add(1, Ordering::Relaxed);
                    thread::yield_now();
                }
                if need_resched.load(Ordering::Acquire) {
                    Ok(ExecutorExit::Preempted)
                } else {
                    Err(TrapError::Hypervisor(
                        "fake compute task was never kicked".to_owned(),
                    ))
                }
            }
            Step::ComputeUntilNotifiedKick => {
                let armed = binding
                    .shutdown_kick_armed
                    .lock()
                    .take()
                    .expect("shutdown kick arming receiver");
                // Setup has its own outer guard, covering the coordinator's
                // bounded root/entry observations and close handshake. The
                // two-second compute bound starts only after shutdown is armed.
                armed
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|error| {
                        TrapError::Hypervisor(format!("shutdown kick was never armed: {error}"))
                    })?;
                let notification = self
                    .factory
                    .hardware_kick_channels
                    .lock()
                    .get_mut(&self.id)
                    .expect("exact executor's hardware kick channel")
                    .receiver
                    .take()
                    .expect("exact executor's hardware kick receiver");
                notification
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|error| {
                        TrapError::Hypervisor(format!(
                            "fake compute task was never kicked: {error}"
                        ))
                    })?;
                assert!(
                    need_resched.load(Ordering::Acquire),
                    "hardware kick publishes reschedule state"
                );
                Ok(ExecutorExit::Preempted)
            }
            Step::Block => {
                let continuation = binding.blocked_continuation.lock().take();
                let vfork_activation = binding.blocked_vfork_activation.lock().take();
                if let Some(continuation) = continuation {
                    Ok(ExecutorExit::BlockedContinuation {
                        continuation: Box::new(continuation),
                        vfork_activation,
                    })
                } else {
                    Ok(ExecutorExit::Blocked(BlockedReason::HostWait))
                }
            }
            Step::Yield => Ok(ExecutorExit::Yielded),
            Step::Preempt => {
                need_resched.store(false, Ordering::Release);
                Ok(ExecutorExit::Preempted)
            }
            Step::Exit => {
                self.exit_seen = true;
                Ok(ExecutorExit::Exited)
            }
            Step::FailRun => Err(TrapError::Hypervisor("injected run failure".to_owned())),
            Step::FailRunWith(error) => Err(TrapError::Hypervisor(error.to_owned())),
            Step::PanicRun => panic!("injected executor panic"),
            Step::LoseLease => {
                let lease = submission
                    .authority_slot_mut()
                    .take_lease()
                    .expect("worker injected exact lease");
                std::mem::forget(lease);
                Ok(ExecutorExit::InvalidState)
            }
            Step::Invalid => Ok(ExecutorExit::InvalidState),
        }
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        let receipt = ExecutorCpuReceipt {
            user_ns: self.user_ns,
            system_ns: self.system_ns,
        };
        self.user_ns = 0;
        self.system_ns = 0;
        receipt
    }

    fn hardware_kick(&self) -> Result<super::ExactHardwareKick, TrapError> {
        if self.factory.fail_hardware_kick.load(Ordering::SeqCst) {
            return Err(TrapError::Hypervisor(
                "injected missing exact hardware identity".to_owned(),
            ));
        }
        let raw_vcpu_id = u64::from(self.id.raw_for_probe())
            + self.factory.hardware_vcpu_offset.load(Ordering::SeqCst);
        if let Some((_, ref idle_kick)) = self.factory.armed_idle {
            return super::ExactHardwareKick::new(
                Box::new(idle_kick.clone()),
                raw_vcpu_id.max(1),
                super::current_owner_thread_port(),
            );
        }
        if self.factory.notify_hardware_kicks.load(Ordering::Acquire) {
            // Hardware identity audits ask for another handle to the same
            // vCPU. They must observe the same channel as the create handle.
            let notification = self
                .factory
                .hardware_kick_channels
                .lock()
                .entry(self.id)
                .or_insert_with(|| {
                    let (notification, receiver) = std::sync::mpsc::channel();
                    TestKickChannel {
                        notification,
                        receiver: Some(receiver),
                    }
                })
                .notification
                .clone();
            return super::ExactHardwareKick::new(
                Box::new(ArmedTestVcpuKick {
                    armed: Arc::clone(&self.factory.hardware_kicks_armed),
                    notification,
                }),
                raw_vcpu_id.max(1),
                super::current_owner_thread_port(),
            );
        }
        Ok(test_hardware_kick(raw_vcpu_id))
    }

    fn save(&mut self, lease: ThreadExecutionLease) -> Result<SavedRunnable, ExecutorSaveError> {
        assert_eq!(thread::current().id(), self.owner);
        let Some((thread, generation, binding)) = self.current.take() else {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor("save without loaded task".to_owned()),
                lease,
            ));
        };
        self.factory
            .record(BackendEventKind::Save, self.id, Some((thread, generation)));
        self.factory
            .concurrent_loads
            .lock()
            .remove(&(thread, generation));
        binding.set_cpu_residency(super::residency::TaskCpuResidency::Resident {
            executor: self.id,
            generation: self.residency_generation,
        });
        self.resident_task = Some((thread, generation, Arc::clone(&binding)));
        if binding.save_fails.load(Ordering::SeqCst) {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor("injected save failure".to_owned()),
                lease,
            ));
        }
        if !binding.audit_fails.load(Ordering::SeqCst) {
            self.credentials = 0;
            self.restart_state = 0;
            self.mailbox = 0;
            self.tls = 0;
        }
        match self.factory.owner_dirty_mode.load(Ordering::SeqCst) {
            1 => {
                let guard = carrick_thread::fork_quiesce::TopologyDepth::acquire();
                self.owner_dirty_cleanup = Some(Box::new(move || drop(guard)));
            }
            3 => {
                let guard = SyscallDispatcher::dirty_executor_boundary_path_guard_for_test();
                self.owner_dirty_cleanup = Some(Box::new(move || drop(guard)));
            }
            4 => {
                let guard =
                    carrick_kernel::dispatch::resources::dirty_executor_boundary_resources_guard_for_test();
                self.owner_dirty_cleanup = Some(Box::new(move || drop(guard)));
            }
            5 => {
                let guard = carrick_kernel::fanotify::InternalOpenGuard::enter();
                self.owner_dirty_cleanup = Some(Box::new(move || drop(guard)));
            }
            6 => {
                let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
                let mut previous = unsafe { std::mem::zeroed::<libc::sigset_t>() };
                assert_eq!(unsafe { libc::sigemptyset(&mut blocked) }, 0);
                assert_eq!(unsafe { libc::sigaddset(&mut blocked, libc::SIGUSR1) }, 0);
                assert_eq!(
                    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) },
                    0
                );
                self.owner_dirty_cleanup = Some(Box::new(move || {
                    assert_eq!(
                        unsafe {
                            libc::pthread_sigmask(
                                libc::SIG_SETMASK,
                                &previous,
                                std::ptr::null_mut(),
                            )
                        },
                        0
                    );
                }));
            }
            7 => {
                let fds = SyscallDispatcher::dirty_sysv_executor_boundary_state_for_test();
                self.factory.owner_dirty_fds.lock().push(fds);
            }
            _ => {}
        }
        self.factory.record(
            BackendEventKind::SaveComplete,
            self.id,
            Some((thread, generation)),
        );
        Ok(SavedRunnable::new(lease))
    }

    fn invalidate_asid(
        &mut self,
        generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        assert_eq!(thread::current().id(), self.owner);
        if self
            .factory
            .fail_invalidation_generation
            .load(Ordering::SeqCst)
            == generation.generation()
        {
            return Err(TrapError::Hypervisor(
                "injected ASID invalidation failure".to_owned(),
            ));
        }
        self.factory
            .record(BackendEventKind::Invalidate, self.id, None);
        if let Some(gate) = self.factory.invalidation_gate.lock().take() {
            let _ = gate.send(());
        }
        if let Some(resume) = self.factory.invalidation_resume.lock().take() {
            let _ = resume.recv_timeout(Duration::from_secs(5));
        }
        Ok(())
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        assert_eq!(thread::current().id(), self.owner);
        self.factory.record(BackendEventKind::Audit, self.id, None);
        if self.current.is_none()
            && self.factory.panic_initial_audit_call.load(Ordering::SeqCst) == self.create_call
        {
            if let Some(gate) = self.factory.initial_audit_gate.lock().take() {
                gate.wait();
            }
            panic!("injected initial boundary audit panic");
        }
        if self
            .current
            .as_ref()
            .is_some_and(|(_, _, binding)| binding.audit_fails.load(Ordering::SeqCst))
            || self.credentials != 0
            || self.restart_state != 0
            || self.mailbox != 0
            || self.tls != 0
        {
            return Err(TrapError::Hypervisor(
                "injected or observed dirty executor boundary".to_owned(),
            ));
        }
        Ok(())
    }

    fn detach_loaded_task(&mut self) -> Result<(), TrapError> {
        if let Some((thread, generation, binding)) = self.current.take() {
            self.factory
                .concurrent_loads
                .lock()
                .remove(&(thread, generation));
            if !binding.audit_fails.load(Ordering::SeqCst) {
                self.credentials = 0;
                self.restart_state = 0;
                self.mailbox = 0;
                self.tls = 0;
            }
        }
        Ok(())
    }

    fn flush_resident_task(&mut self) -> Result<(), TrapError> {
        if self.exit_seen
            && self
                .factory
                .snapshot_after_exit_fails
                .load(Ordering::SeqCst)
        {
            return Err(TrapError::Hypervisor(
                "last syscall completion has retired its CPU snapshot".to_owned(),
            ));
        }
        if let Some((_thread, _gen, res_binding)) = self.resident_task.take() {
            self.factory.snapshot_count.fetch_add(1, Ordering::SeqCst);
            let state = test_guest_cpu_state(res_binding.marker);
            res_binding.set_cpu_residency(super::residency::TaskCpuResidency::Materialized(state));
            self.residency_generation = self.residency_generation.next();
        }
        Ok(())
    }

    fn retire_terminal_resident_task(&mut self, thread: ThreadKey) -> Result<(), TrapError> {
        if !self.exit_seen {
            return Err(TrapError::Hypervisor(
                "terminal residency retired before exit completion".to_owned(),
            ));
        }
        if let Some((resident_thread, generation, binding)) = self.resident_task.take() {
            if resident_thread != thread {
                self.resident_task = Some((resident_thread, generation, binding));
                return Err(TrapError::Hypervisor(
                    "terminal resident record belongs to another thread".to_owned(),
                ));
            }
            binding.clear_terminal_cpu_residency()?;
            self.residency_generation = self.residency_generation.next();
        }
        Ok(())
    }

    fn destroy(mut self) -> Result<(), TrapError> {
        assert_eq!(thread::current().id(), self.owner);
        let _ = self.flush_resident_task();
        if let Some(cleanup) = self.owner_dirty_cleanup.take() {
            cleanup();
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if let Some(topology) = &self.factory.topology {
            topology.destroy_worker().map_err(TrapError::Hypervisor)?;
        }
        self.factory
            .record(BackendEventKind::Destroy, self.id, None);
        match self.factory.destroy_mode.load(Ordering::SeqCst) {
            1 => Err(TrapError::Hypervisor(
                "injected executor destroy failure".to_owned(),
            )),
            2 => panic!("injected executor destroy panic"),
            _ => Ok(()),
        }
    }

    fn residency_generation(&self) -> super::residency::ResidencyGeneration {
        self.residency_generation
    }

    fn snapshot_resident_task(
        &mut self,
        generation: super::residency::ResidencyGeneration,
    ) -> Result<GuestCpuState, TrapError> {
        if generation != self.residency_generation {
            return Err(TrapError::Hypervisor(
                "stale residency generation".to_owned(),
            ));
        }
        let Some((_thread, _gen, resident_binding)) = self.resident_task.take() else {
            return Err(TrapError::Hypervisor(
                "no resident task on executor".to_owned(),
            ));
        };
        self.factory.snapshot_count.fetch_add(1, Ordering::SeqCst);
        let state = test_guest_cpu_state(resident_binding.marker);
        resident_binding.set_cpu_residency(super::residency::TaskCpuResidency::Materialized(
            state.clone(),
        ));
        self.residency_generation = self.residency_generation.next();
        Ok(state)
    }
}

fn bootstrap(pid: i32) -> (Arc<Kernel>, KernelContext) {
    let input = RootBootstrap::for_reference_model(
        pid,
        ThreadId::synthetic_for_tests(pid),
        "executor test".to_owned(),
    )
    .expect("bootstrap input");
    Kernel::bootstrap_root(input).expect("kernel")
}

#[test]
fn executor_event_ring_excludes_nonleader_quantum_churn() {
    assert_eq!(process_leader_event_identity(5, 5), Some((5, 5)));
    assert_eq!(process_leader_event_identity(5, 6), None);
}

#[test]
fn executor_claim_probe_keeps_invalid_snapshot_claims_observable() {
    assert_eq!(executor_claim_probe_asid_generation(Some(17)), 17);
    assert_eq!(executor_claim_probe_asid_generation(None), 0);
}

#[test]
fn pre_fork_exec_hardware_and_shutdown_guards_are_fail_closed() {
    let source = include_str!("../executor.rs");
    let backend_source = include_str!("backend.rs");
    let concrete_load = backend_source
        .split("PersistentExecutor for HvpatchPersistentExecutor<V>")
        .nth(1)
        .and_then(|tail| tail.split("fn run_until_boundary").next())
        .expect("concrete HVPatch task load");
    let begin_asid = concrete_load
        .find("begin_asid_load")
        .expect("strong ASID load admission");
    let overlay = concrete_load
        .find("overlay_task_state_on_live_executor")
        .expect("live executor task overlay");
    let resident = concrete_load
        .find("mark_resident")
        .expect("post-install ASID residence");
    let dirty = concrete_load
        .find("arm_hardware_dirty")
        .expect("pre-mutation ASID load arm");
    assert!(begin_asid < dirty && dirty < overlay && overlay < resident);
    // The installed context reaches the PE at the task's own next entry (a
    // context synchronization event); the load runs no vCPU of its own.
    assert!(
        !concrete_load.contains(".run(") && !concrete_load.contains("task_load_barrier"),
        "a task load must not spend an hv_vcpu_run round trip of its own"
    );

    let worker_loop = source
        .split("fn run_executor_loop")
        .nth(1)
        .and_then(|tail| tail.split("fn service_owner_thread_commands").next())
        .expect("persistent worker loop");
    let save = worker_loop.find("backend.save(lease)").expect("task save");
    let invalidate = worker_loop
        .find("invalidate_after_exec")
        .expect("post-save ASID invalidation");
    let release = worker_loop
        .find("retirement.complete(root_receipt)")
        .expect("post-ack ASID/root release");
    assert!(save < invalidate && invalidate < release);
    let exec_retirement = worker_loop
        .split("if let Some(mut retirement) = pending_exec_retirement.take()")
        .nth(1)
        .and_then(|tail| {
            tail.split("if let Some(mut retirement) = terminal_retirement")
                .next()
        })
        .expect("exec retirement order");
    let exec_invalidate = exec_retirement
        .find("invalidate_after_exec")
        .expect("exec exact TLBI fanout");
    let exec_cleanup = exec_retirement
        .find("retire_detached_exec_predecessor")
        .expect("detached exec predecessor cleanup");
    let exec_ticket = exec_retirement
        .find("take_root_retirement_ticket")
        .expect("exec root retirement ticket");
    let exec_release = exec_retirement
        .find("retirement.complete(root_receipt)")
        .expect("exec ASID/root release");
    assert!(
        exec_invalidate < exec_ticket && exec_ticket < exec_cleanup && exec_cleanup < exec_release
    );
    let terminal = worker_loop
        .split("if let Some(mut retirement) = terminal_retirement")
        .nth(1)
        .and_then(|tail| tail.split("if let Some(authority)").next())
        .expect("terminal retirement order");
    let terminal_invalidate = terminal
        .find("invalidate_after_exec")
        .expect("terminal exact TLBI fanout");
    let detached_cleanup = terminal
        .find("retire_detached_address_space")
        .expect("detached stage-2/inventory cleanup");
    let terminal_ticket = terminal
        .find("take_root_retirement_ticket")
        .expect("terminal root retirement ticket");
    let terminal_release = terminal
        .find("retirement.complete(root_receipt)")
        .expect("terminal ASID/root release");
    assert!(
        terminal_invalidate < terminal_ticket
            && terminal_ticket < detached_cleanup
            && detached_cleanup < terminal_release
    );
    assert!(!terminal.contains("acquire_process_retire_topology_lock_servicing"));
    let pre_load = worker_loop
        .split("if let Err(error) = backend.load(&task)")
        .next()
        .expect("worker pre-load path");
    assert!(
        !pre_load.contains("invalidate_asid"),
        "ordinary task load must never invalidate an ASID"
    );

    let concrete_retarget = backend_source
        .split(concat!("let binding = ", "retarget.successor;"))
        .nth(1)
        .and_then(|tail| tail.split("fn save(").next())
        .expect("concrete HVPatch loaded retarget");
    assert!(concrete_retarget.contains("validate_loaded_hardware_identity()?"));

    let exec_cutover = source
        .split("if let Some(replacement) = exec_replacement")
        .nth(1)
        .and_then(|tail| tail.split("} else if let Err").next())
        .expect("worker-owned exec cutover");
    assert!(exec_cutover.contains("retarget_exec_replacement("));
    let exec_cutover = source
        .split("pub(crate) fn retarget_exec_replacement<")
        .nth(1)
        .and_then(|tail| tail.split("fn run_executor_loop").next())
        .expect("shared exec retarget");
    let validate = exec_cutover
        .find("validate_loaded_hardware_identity()")
        .expect("live vCPU/Mach preflight");
    let publish = exec_cutover
        .find(".replace_exec(")
        .expect("combined successor publication");
    assert!(validate < publish);

    let pool_source = include_str!("pool.rs");
    let marker = pool_source
        .find(concat!("post-join exact dormant ", "cancellation failed"))
        .expect("post-join cancellation boundary");
    let cancel = pool_source[..marker]
        .rfind("cancel_dormant")
        .expect("stable exact cancellation");
    let fail_stop = pool_source[marker..]
        .find("carrick_fatal!")
        .map(|offset| marker + offset)
        .expect("cancellation failure fail-stop");
    let wait = pool_source[fail_stop..]
        .find("self.scheduler.wait_closed()")
        .map(|offset| fail_stop + offset)
        .expect("queue closure wait");
    assert!(cancel < fail_stop && fail_stop < wait);
}

#[test]
fn hvpatch_quantum_borrows_a_fresh_injected_engine_at_every_boundary() {
    #[derive(Default)]
    struct InjectedEngine {
        polls: usize,
    }

    struct SevenBoundaryJob {
        exits: VecDeque<ExecutorExit>,
        observed: Arc<parking_lot::Mutex<Vec<usize>>>,
    }

    impl crate::vcpu_loop::continuation::PersistentQuantumJob for SevenBoundaryJob {
        fn poll_quantum_with_engine(
            &mut self,
            engine: &mut dyn std::any::Any,
            control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            let engine = engine
                .downcast_mut::<InjectedEngine>()
                .expect("exact injected engine type");
            engine.polls += 1;
            self.observed.lock().push(engine.polls);
            assert!(!control.need_resched());
            let _ = control.submission();
            self.exits.pop_front().expect("scripted boundary")
        }
    }

    let boundaries = [
        ExecutorExit::Blocked(BlockedReason::HostWait),
        ExecutorExit::Blocked(BlockedReason::ChildState),
        ExecutorExit::Yielded,
        ExecutorExit::Quiesced,
        ExecutorExit::Preempted,
        ExecutorExit::Yielded,
        ExecutorExit::Exited,
    ];
    let expected_discriminants = boundaries
        .iter()
        .map(std::mem::discriminant)
        .collect::<Vec<_>>();
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let quantum = crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
        Box::new(SevenBoundaryJob {
            exits: boundaries.into_iter().collect(),
            observed: Arc::clone(&observed),
        }),
        completion.clone(),
    );
    let (kernel, _) = bootstrap(13_991);
    let scheduler = Scheduler::new(Arc::clone(&kernel));
    let reject_descendant = |_, _| {
        Err(TrapError::Hypervisor(
            "seven-boundary test publishes no descendants".to_owned(),
        ))
    };
    let mut submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &reject_descendant,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::default(),
        exec_replacement: None,
    };
    let need_resched = AtomicBool::new(false);
    let mut control = HvpatchQuantumControl::for_test(&need_resched, &mut submission);

    for (index, expected) in expected_discriminants.into_iter().enumerate() {
        // This value represents the executor-owned engine after load. It is
        // dropped after every returned boundary, exactly where the real
        // backend's save path detaches its task state from the worker vCPU.
        let mut engine = InjectedEngine::default();
        let actual = quantum.poll_quantum_with_engine(&mut engine, &mut control);
        assert_eq!(std::mem::discriminant(&actual), expected);
        assert_eq!(engine.polls, 1, "boundary {index} reused a retained engine");
    }
    assert_eq!(*observed.lock(), vec![1; 7]);
    quantum.after_terminal_settlement();
    assert!(completion.is_finished());
}

pub(super) fn sibling(
    kernel: &Arc<Kernel>,
    parent: &KernelContext,
    host_tid: i32,
) -> KernelContext {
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
        .reserve_fork(
            parent,
            ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("process fork plan"),
            name.to_owned(),
            None,
        )
        .expect("reserve process child")
        .prepare_reference(ThreadId::synthetic_for_tests(host_tid))
        .expect("prepare process child")
        .commit()
        .expect("publish process child")
        .start_child()
        .expect("start process child")
        .into_parts()
        .0
}

/// A `CLONE_VM | CLONE_VFORK` child: another process sharing `parent`'s MM.
pub(super) fn vfork_child(
    kernel: &Arc<Kernel>,
    parent: &KernelContext,
    host_tid: i32,
) -> KernelContext {
    kernel
        .reserve_fork(
            parent,
            ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM)
                .expect("vfork plan"),
            "vfork-root-exit".to_owned(),
            None,
        )
        .expect("reserve vfork child")
        .prepare_reference(ThreadId::synthetic_for_tests(host_tid))
        .expect("prepare vfork child")
        .commit()
        .expect("publish vfork child")
        .start_child()
        .expect("start vfork child")
        .into_parts()
        .0
}

pub(crate) fn task_state(context: &KernelContext, marker: u64) -> MigratableTaskState {
    task_state_with_continuation(context, marker, None)
}

fn task_state_with_continuation(
    context: &KernelContext,
    marker: u64,
    syscall_continuation: Option<Aarch64SyscallContinuationV1>,
) -> MigratableTaskState {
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
            syscall_continuation,
            mm_generation: mm.raw(),
            asid_generation: mm.raw(),
        }),
        mm,
        asid_generation: mm.raw(),
    }
}

pub(super) fn publish(context: &KernelContext, marker: u64) -> ExecutionGeneration {
    context
        .thread()
        .publish_initial_task_state(task_state(context, marker))
        .expect("publish task state")
}

pub(crate) fn hvpatch_test_binding(
    context: &KernelContext,
    state: &MigratableTaskState,
    marker: u64,
) -> Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding> {
    hvpatch_test_binding_with_completion(
        context,
        state,
        marker,
        crate::vcpu_loop::continuation::LogicalJobCompletion::pending(),
    )
}

fn hvpatch_test_binding_with_completion(
    context: &KernelContext,
    state: &MigratableTaskState,
    marker: u64,
    completion: crate::vcpu_loop::continuation::LogicalJobCompletion,
) -> Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding> {
    struct ExitJob;

    impl crate::vcpu_loop::continuation::PersistentQuantumJob for ExitJob {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            ExecutorExit::Exited
        }
    }

    assert_eq!(context.shared().mm().id(), state.mm);
    Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: state.cpu.guest_abi(),
            version: state.cpu.version(),
            mm: state.mm,
            asid_generation: state.asid_generation,
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            completion,
        )),
        Box::new(marker),
    ))
}

pub(crate) fn activate_hvpatch_test_submission(
    dormant: super::PreparedTaskSubmission<crate::vcpu_loop::continuation::HvpatchTaskBinding>,
    scheduler: &Scheduler,
    context: &KernelContext,
    state: &MigratableTaskState,
    generation: ExecutionGeneration,
    binding: &crate::vcpu_loop::continuation::HvpatchTaskBinding,
) {
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("exact opened start gate");
    let proof =
        TaskActivationProof::validate(context, state, generation, binding.identity(), start_gate)
            .expect("exact activation proof");
    dormant
        .activate(scheduler, Arc::clone(context.thread()), proof)
        .expect("activate exact dormant submission");
}

#[test]
fn dormant_submission_is_invisible_until_exact_activation() {
    let (kernel, context) = bootstrap(13_993);
    let state = task_state(&context, 93);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();
    let binding = hvpatch_test_binding(&context, &state, 93);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            super::TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");

    assert_eq!(scheduler.queued_len(), 0);
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_err()
    );
    activate_hvpatch_test_submission(
        dormant,
        &scheduler,
        &context,
        &state,
        generation,
        binding.as_ref(),
    );
    assert_eq!(scheduler.queued_len(), 1);
    let resolved = <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
        directory.as_ref(),
        context.thread().key(),
        generation,
    )
    .expect("binding visible only after activation");
    assert!(Arc::ptr_eq(&resolved, &binding));
}

#[test]
fn shared_submission_directory_accepts_a_non_hvpatch_binding() {
    let (kernel, context) = bootstrap(13_994);
    let state = task_state(&context, 94);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(super::TaskBindingDirectory::<FakeBinding>::default());
    directory.install_scheduler(&scheduler).unwrap();
    let binding = FakeBinding::new(94, []);
    FakeFactory::default().install(&context, Arc::clone(&binding));
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare generic root");
    assert_eq!(scheduler.queued_len(), 0);
    assert!(
        directory
            .resolve_active(context.thread().key(), generation)
            .is_err()
    );
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("open initial root gate");
    let proof = super::TaskActivationProof::validate(
        &context,
        &state,
        generation,
        binding.load_identity(),
        start_gate,
    )
    .expect("generic activation proof");
    dormant
        .activate(&scheduler, Arc::clone(context.thread()), proof)
        .expect("activate generic root");
    assert_eq!(scheduler.queued_len(), 1);
    assert!(Arc::ptr_eq(
        &directory
            .resolve_active(context.thread().key(), generation)
            .expect("resolve active generic root"),
        &binding
    ));
    assert!(
        directory
            .bindings
            .lock()
            .get(&(context.thread().key(), generation))
            .is_some_and(|record| record.active && Arc::ptr_eq(&record.binding, &binding))
    );
}

/// The issued x86 binding and saved CPU image of `context`'s task at
/// `execution`, on page-table root `root` and context generation `asid`.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
fn x86_task_fixture(
    context: &KernelContext,
    execution: ExecutionGeneration,
    root: u64,
    asid: u64,
) -> (
    carrick_hal::guest_arch_binding::GuestArchBinding,
    MigratableTaskState,
) {
    use carrick_hal::guest_arch_binding::{
        GuestArchBinding,
        core_arch::{
            AddressContext, CarrierGeneration, ContextGeneration,
            ExecutionGeneration as ArchGeneration, FrameGpa, MmGeneration, RootGpa, TaskIdentity,
            TaskSerial,
        },
    };
    use carrick_hal::threaded::{
        X86_TASK_RESUME_MAGIC, X86_TASK_RESUME_PAYLOAD_LEN, X86_TASK_XSAVE_LEN, X86TaskCpuStateV1,
    };
    let nonzero = |raw| std::num::NonZeroU64::new(raw).expect("nonzero identity");
    let root = RootGpa::page_aligned(FrameGpa::new(root)).expect("aligned root");
    let arch = GuestArchBinding::x86(
        TaskIdentity {
            carrier: CarrierGeneration::new(nonzero(8)),
            task: TaskSerial::new(nonzero(context.task().key().serial.raw())),
            execution: ArchGeneration::new(nonzero(execution.raw())),
        },
        AddressContext {
            root,
            mm: MmGeneration::new(context.shared().mm().id().nonzero()),
            generation: ContextGeneration::new(nonzero(asid)),
        },
    );
    let mut resume = [0u8; X86_TASK_RESUME_PAYLOAD_LEN];
    resume[56..64].copy_from_slice(&X86_TASK_RESUME_MAGIC.to_le_bytes());
    let mut gprs = [0; 16];
    gprs[7] = 0x9000;
    let cpu = X86TaskCpuStateV1::new(
        gprs,
        0x400000,
        0x202,
        gprs[7],
        0x8000_0031,
        root.address().raw(),
        0x40620,
        0xd01,
        0,
        0,
        context.shared().mm().id().raw(),
        asid,
        vec![0; X86_TASK_XSAVE_LEN],
        resume.to_vec(),
    )
    .expect("valid x86 state");
    let state = MigratableTaskState {
        cpu: GuestCpuState::from_x86_64_v1(cpu).expect("saved x86 CPU"),
        mm: context.shared().mm().id(),
        asid_generation: asid,
    };
    (arch, state)
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[test]
fn kvm_binding_requires_issued_task_mm_and_saved_x86_generation() {
    use carrick_hal::guest_arch_binding::{GuestArchBinding, core_arch::TaskSerial};
    let (kernel, context) = bootstrap(13_995);
    let nonzero = |raw| std::num::NonZeroU64::new(raw).expect("nonzero identity");
    let (arch, state) = x86_task_fixture(&context, ExecutionGeneration::INITIAL, 0x7000, 1);
    let binding =
        super::cpl0::Cpl0TaskBinding::new(&context, &state, arch, ExecutionGeneration::INITIAL)
            .expect("issued KVM root binding");
    binding
        .validate_task_state(&state)
        .expect("exact x86 state");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(super::cpl0::Cpl0TaskBindingDirectory::default());
    <super::cpl0::Cpl0TaskBindingDirectory as TaskBindingResolver<_>>::install_scheduler(
        &directory, &scheduler,
    )
    .expect("install KVM resolver");
    let generation = scheduler
        .publish_initial_task_state_gated(context.thread(), state.clone())
        .expect("publish gated x86 root");
    let binding = Arc::new(binding);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            super::TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare KVM root");
    assert_eq!(scheduler.queued_len(), 0);
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("open KVM root gate");
    let proof = super::TaskActivationProof::validate(
        &context,
        &state,
        generation,
        binding.load_identity(),
        start_gate,
    )
    .expect("validate KVM root publication");
    dormant
        .activate(&scheduler, Arc::clone(context.thread()), proof)
        .expect("activate KVM root");
    assert_eq!(scheduler.queued_len(), 1);
    assert!(Arc::ptr_eq(
        &<super::cpl0::Cpl0TaskBindingDirectory as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .expect("resolve KVM root"),
        &binding,
    ));
    let mut wrong_generation = state.clone();
    wrong_generation.asid_generation = 2;
    assert!(binding.validate_task_state(&wrong_generation).is_err());
    let mut wrong_task = arch.task();
    wrong_task.task = TaskSerial::new(nonzero(context.task().key().serial.raw() + 1));
    assert!(
        super::cpl0::Cpl0TaskBinding::new(
            &context,
            &state,
            GuestArchBinding::x86(wrong_task, arch.context()),
            ExecutionGeneration::INITIAL,
        )
        .is_err()
    );
}

/// #2142: a root `execve` mints a new MM, thread key and execution
/// generation. The CPL0 directory must move the root's combined binding and
/// submission authority to that exact successor in the scheduler's retarget
/// transaction, and the predecessor binding must stop resolving.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[test]
fn kvm_exec_replacement_rebinds_root_to_successor_and_retires_predecessor() {
    type Cpl0Directory = super::cpl0::Cpl0TaskBindingDirectory;
    let (kernel, context) = bootstrap(14_142);
    let (_, state) = x86_task_fixture(&context, ExecutionGeneration::INITIAL, 0x7000, 1);
    let old_generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish x86 root");
    let (arch, _) = x86_task_fixture(&context, old_generation, 0x7000, 1);
    let old_binding = Arc::new(
        super::cpl0::Cpl0TaskBinding::new(&context, &state, arch, old_generation)
            .expect("issued KVM root binding"),
    );
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let directory = Arc::new(Cpl0Directory::default());
    <Cpl0Directory as TaskBindingResolver<_>>::install_scheduler(&directory, &scheduler)
        .expect("install KVM resolver");
    directory
        .publish(
            context.thread().key(),
            old_generation,
            Arc::clone(&old_binding),
        )
        .unwrap();
    let authority = scheduler
        .admit_root(context.thread().key(), old_generation)
        .unwrap();
    directory
        .install_root_authority(&scheduler, Arc::clone(context.thread()), authority)
        .unwrap();
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let registration = scheduler.register_executor(worker.clone()).unwrap();
    let mut running = scheduler.take(&registration).unwrap();
    let worker_id = running.executor();
    let predecessor_authority =
        <Cpl0Directory as TaskBindingResolver<_>>::take_submission_authority(
            directory.as_ref(),
            context.thread().key(),
            old_generation,
        )
        .expect("running generation authority");

    let prepared = kernel
        .prepare_exec_with_registry_id(
            &context,
            ThreadId::synthetic_for_tests(114_142),
            kernel.issue_exec_mm().unwrap(),
            None,
        )
        .unwrap();
    let old_lease = running.take_lease();
    context.thread().exit_from_executor(old_lease).unwrap();
    let committed = kernel.commit_exec_transition(prepared, None).unwrap();
    let committed_context = committed.context().retain_exact();
    let new_mm = committed_context.shared().mm().id();
    let committed = committed
        .attach_successor_asid_generation(new_mm, 2)
        .unwrap();
    assert_ne!(new_mm, context.shared().mm().id());
    assert_ne!(committed_context.thread().key(), context.thread().key());
    let (_, successor_state) =
        x86_task_fixture(&committed_context, ExecutionGeneration::INITIAL, 0x9000, 2);
    let new_generation = committed_context
        .thread()
        .publish_initial_task_state(successor_state.clone())
        .unwrap();
    let (successor_arch, _) = x86_task_fixture(&committed_context, new_generation, 0x9000, 2);
    let new_lease = committed_context
        .thread()
        .claim_runnable(worker_id)
        .unwrap();
    let identity = TaskLoadIdentity {
        abi: carrick_abi::LinuxGuestAbi::X86_64,
        version: 1,
        mm: new_mm,
        asid_generation: 2,
    };
    let replacement = scheduler
        .retarget_running_exec(&mut running, committed, new_lease, |transition| {
            directory.replace_exec(
                &scheduler,
                ExecBindingTransition {
                    predecessor_thread: context.thread().key(),
                    predecessor_generation: old_generation,
                    successor: super::ExecSuccessorRequest {
                        thread: transition.successor_thread,
                        generation: new_generation,
                        identity,
                        custody: Some(super::ExecSuccessorCustody::Cpl0(successor_arch)),
                        context: transition.context().retain_exact(),
                    },
                    authority: Some(predecessor_authority),
                },
            )
        })
        .expect("CPL0 directory rebinds the exec successor");
    let super::ExecBindingReplacement {
        binding: successor,
        authority: successor_authority,
    } = replacement;
    <Cpl0Directory as TaskBindingResolver<_>>::restore_submission_authority(
        directory.as_ref(),
        successor_authority.expect("exec retains exact successor authority"),
    )
    .unwrap();

    assert_eq!(running.executor(), worker_id);
    assert_eq!(running.thread_key(), committed_context.thread().key());
    assert_eq!(running.generation(), new_generation);
    assert_eq!(successor.load_identity(), identity);
    assert_eq!(successor.arch(), successor_arch);
    assert!(Arc::ptr_eq(
        &<Cpl0Directory as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            committed_context.thread().key(),
            new_generation,
        )
        .expect("successor binding resolves"),
        &successor,
    ));
    assert!(
        <Cpl0Directory as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            old_generation,
        )
        .is_err(),
        "the predecessor binding is retired by the swap"
    );
    successor
        .validate_task_state(&successor_state)
        .expect("successor binding accepts the replaced image");
    assert!(
        successor.validate_task_state(&state).is_err(),
        "successor binding refuses the predecessor image"
    );
    assert!(
        old_binding.validate_task_state(&successor_state).is_err(),
        "stale predecessor binding refuses the successor image"
    );
    assert!(
        directory
            .replace_exec(
                &scheduler,
                ExecBindingTransition {
                    predecessor_thread: context.thread().key(),
                    predecessor_generation: old_generation,
                    successor: super::ExecSuccessorRequest {
                        thread: committed_context.thread().key(),
                        generation: ExecutionGeneration::from_raw(new_generation.raw() + 1),
                        identity,
                        custody: Some(super::ExecSuccessorCustody::Cpl0(successor_arch)),
                        context: committed_context.retain_exact(),
                    },
                    authority: None,
                },
            )
            .is_err(),
        "a retired predecessor cannot rebind a second successor"
    );
    old_binding
        .validate_task_state(&state)
        .expect("the predecessor still validates its own image before transfer");
    old_binding
        .mark_exec_transferred()
        .expect("the predecessor gives its terminal role to the successor once");
    assert!(old_binding.mark_exec_transferred().is_err());
    assert!(
        old_binding.validate_task_state(&state).is_err(),
        "a transferred predecessor refuses even its own image"
    );
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&registration).unwrap();
    scheduler.close();
    scheduler.wait_closed();
}

/// An executor kick that records, every time the scheduler consults its
/// binding, whether the HVPatch binding directory was free. Exec retarget
/// nests `directory.bindings` INSIDE a kick's binding lock
/// (`rebind_exact_with` -> `replace_exec`), so any publication that
/// consults kicks while holding the directory closes an ABBA cycle.
struct DirectoryLockOrderProbeKick {
    directory: Arc<TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding>>,
    consulted: AtomicUsize,
    directory_free: AtomicBool,
}

impl std::fmt::Debug for DirectoryLockOrderProbeKick {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectoryLockOrderProbeKick")
            .field("consulted", &self.consulted.load(Ordering::Acquire))
            .field(
                "directory_free",
                &self.directory_free.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl ExecutorKick for DirectoryLockOrderProbeKick {
    fn try_bind(&self, _binding: ExecutorBinding) -> bool {
        false
    }

    fn unbind(&self, _binding: ExecutorBinding) {}

    fn rebind_exact_with(
        &self,
        _predecessor: ExecutorBinding,
        _successor: ExecutorBinding,
        _publish: &mut dyn FnMut() -> bool,
    ) -> bool {
        false
    }

    fn deliver_exact(&self, _token: ExecutorKickToken) -> bool {
        false
    }

    fn current_binding(&self) -> Option<ExecutorBinding> {
        self.consulted.fetch_add(1, Ordering::AcqRel);
        if self.directory.bindings.try_lock().is_none() {
            self.directory_free.store(false, Ordering::Release);
        }
        None
    }
}

#[test]
fn exact_activation_publishes_without_holding_the_binding_directory() {
    let (kernel, context) = bootstrap(13_994);
    let state = task_state(&context, 94);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();
    let probe = Arc::new(DirectoryLockOrderProbeKick {
        directory: Arc::clone(&directory),
        consulted: AtomicUsize::new(0),
        directory_free: AtomicBool::new(true),
    });
    let registration = scheduler
        .register_executor(Arc::clone(&probe) as Arc<dyn ExecutorKick>)
        .expect("register probe executor");
    let binding = hvpatch_test_binding(&context, &state, 94);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");

    activate_hvpatch_test_submission(
        dormant,
        &scheduler,
        &context,
        &state,
        generation,
        binding.as_ref(),
    );

    assert!(
        probe.consulted.load(Ordering::Acquire) > 0,
        "publication must consult the registered executor kicks"
    );
    assert!(
        probe.directory_free.load(Ordering::Acquire),
        "activation held the binding directory while consulting executor kicks; \
         exec retarget takes those locks in the opposite order"
    );
    assert_eq!(scheduler.queued_len(), 1);
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_ok()
    );
    scheduler.unregister_executor(&registration).unwrap();
}

#[test]
fn opened_start_gate_is_kernel_minted_only_after_start_and_consumed_once() {
    let (kernel, root) = bootstrap(13_989);
    let published = kernel
        .reserve_fork(
            &root,
            ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
            "start-gated".to_owned(),
            None,
        )
        .unwrap()
        .prepare_reference(ThreadId::synthetic_for_tests(23_989))
        .unwrap()
        .commit()
        .unwrap();
    let before_start = published.context().expect("published child context");
    let state = task_state(before_start, 89);
    let generation = before_start
        .thread()
        .publish_initial_task_state(state)
        .unwrap();
    assert!(
        before_start
            .thread()
            .take_opened_start_gate(generation)
            .is_none()
    );

    let started = published.start_child().unwrap();
    assert!(
        started
            .context()
            .thread()
            .take_opened_start_gate(generation)
            .is_some()
    );
    assert!(
        started
            .context()
            .thread()
            .take_opened_start_gate(generation)
            .is_none()
    );
}

#[test]
fn same_task_clone_binding_stays_dormant_until_kernel_gate_opens() {
    let (kernel, root) = bootstrap(13_988);
    let root_state = task_state(&root, 88);
    let root_generation = root
        .thread()
        .publish_initial_task_state(root_state.clone())
        .unwrap();
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();
    let root_binding = hvpatch_test_binding(&root, &root_state, 88);
    let root_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(root.thread()),
            root_generation,
            Arc::clone(&root_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        root_submission,
        &scheduler,
        &root,
        &root_state,
        root_generation,
        root_binding.as_ref(),
    );
    let root_authority = directory
        .take_submission_authority(root.thread().key(), root_generation)
        .unwrap();

    let published = kernel
        .reserve_thread_clone(
            &root,
            ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(23_988))
        .unwrap()
        .reserve_publication_eventually()
        .unwrap()
        .commit()
        .unwrap();
    let child = published.context().unwrap().retain_exact();
    let child_state = task_state(&child, 89);
    let child_generation = child
        .thread()
        .publish_initial_task_state(child_state.clone())
        .unwrap();
    let child_binding = hvpatch_test_binding(&child, &child_state, 89);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::SameTaskSibling {
                grant: (root.thread().key(), root_generation),
            },
            Some(&root_authority),
            Arc::clone(child.thread()),
            child_generation,
            Arc::clone(&child_binding),
        )
        .unwrap();
    assert_eq!(scheduler.queued_len(), 1);
    assert!(
        directory
            .resolve(child.thread().key(), child_generation)
            .is_err()
    );
    assert!(
        child
            .thread()
            .take_opened_start_gate(child_generation)
            .is_none()
    );

    let started = published.start_thread().unwrap();
    let gate = started
        .context()
        .thread()
        .take_opened_start_gate(child_generation)
        .unwrap();
    let proof = TaskActivationProof::validate(
        &child,
        &child_state,
        child_generation,
        child_binding.identity(),
        gate,
    )
    .unwrap();
    dormant
        .activate(&scheduler, Arc::clone(child.thread()), proof)
        .unwrap();
    assert_eq!(scheduler.queued_len(), 2);
    assert!(
        directory
            .resolve(child.thread().key(), child_generation)
            .is_ok()
    );
    directory
        .restore_submission_authority(root_authority)
        .unwrap();
}

#[test]
fn dormant_and_active_clone_directory_retirement_is_exact() {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Phase {
        TidCopyout,
        BackendCommit,
        TokenBind,
        RegistryHandle,
        StartProof,
        Activation,
    }
    for (case, phase) in [
        Phase::TidCopyout,
        Phase::BackendCommit,
        Phase::TokenBind,
        Phase::RegistryHandle,
        Phase::StartProof,
        Phase::Activation,
    ]
    .into_iter()
    .enumerate()
    {
        let (kernel, root) = bootstrap(13_980 + case as i32);
        let root_state = task_state(&root, 80 + case as u64);
        let root_generation = root
            .thread()
            .publish_initial_task_state(root_state.clone())
            .unwrap();
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
        let directory = Arc::new(TaskBindingDirectory::<
            crate::vcpu_loop::continuation::HvpatchTaskBinding,
        >::default());
        directory.install_scheduler(&scheduler).unwrap();
        let root_binding = hvpatch_test_binding(&root, &root_state, 80 + case as u64);
        let root_submission = directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Root,
                None,
                Arc::clone(root.thread()),
                root_generation,
                Arc::clone(&root_binding),
            )
            .unwrap();
        activate_hvpatch_test_submission(
            root_submission,
            &scheduler,
            &root,
            &root_state,
            root_generation,
            root_binding.as_ref(),
        );
        let root_authority = directory
            .take_submission_authority(root.thread().key(), root_generation)
            .unwrap();
        let published = kernel
            .reserve_thread_clone(
                &root,
                ClonePlan::from_flags(
                    LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(23_980 + case as i32))
            .unwrap()
            .commit()
            .unwrap();
        let child = published.context().unwrap().retain_exact();
        let child_state = task_state(&child, 90 + case as u64);
        let child_generation = child
            .thread()
            .publish_initial_task_state(child_state.clone())
            .unwrap();
        let has_logical_handle = matches!(
            phase,
            Phase::RegistryHandle | Phase::StartProof | Phase::Activation
        );
        let completion =
            has_logical_handle.then(crate::vcpu_loop::continuation::LogicalJobCompletion::pending);
        let child_binding = hvpatch_test_binding(&child, &child_state, 90 + case as u64);
        let mut dormant = has_logical_handle.then(|| {
            directory
                .prepare_submission(
                    &scheduler,
                    TaskSubmissionShape::SameTaskSibling {
                        grant: (root.thread().key(), root_generation),
                    },
                    Some(&root_authority),
                    Arc::clone(child.thread()),
                    child_generation,
                    Arc::clone(&child_binding),
                )
                .unwrap()
        });
        if matches!(phase, Phase::StartProof | Phase::Activation) {
            let started = published.start_thread().unwrap();
            let gate = started
                .context()
                .thread()
                .take_opened_start_gate(child_generation)
                .unwrap();
            let proof = TaskActivationProof::validate(
                &child,
                &child_state,
                child_generation,
                child_binding.identity(),
                gate,
            )
            .unwrap();
            if phase == Phase::Activation {
                dormant
                    .take()
                    .unwrap()
                    .activate(&scheduler, Arc::clone(child.thread()), proof)
                    .unwrap();
                assert!(
                    directory
                        .resolve(child.thread().key(), child_generation)
                        .is_ok()
                );
            }
        }
        drop(dormant);
        retire_failed_hvpatch_clone_authority(
            &scheduler,
            &kernel,
            &child,
            child_generation,
            |thread, generation| directory.retire(thread, generation),
        )
        .unwrap();
        if let Some(completion) = &completion {
            assert!(!completion.is_finished());
            completion.publish();
        }
        assert!(completion.as_ref().is_none_or(|value| value.is_finished()));
        assert!(
            directory
                .resolve(child.thread().key(), child_generation)
                .is_err()
        );
        assert!(
            kernel
                .context(root.task().key().id, child.thread().key().tid)
                .is_err()
        );
        assert_eq!(scheduler.queued_len(), 1);
        directory
            .restore_submission_authority(root_authority)
            .unwrap();
    }
}

#[test]
fn task_only_save_restores_worker_vcpu_before_binding_publication_can_fail() {
    let mut worker_vcpu = None;
    let result = restore_worker_vcpu_before_binding_publication(
        &mut worker_vcpu,
        0xfeed_u64,
        (),
        |(), worker_vcpu| {
            assert_eq!(*worker_vcpu, 0xfeed);
            Err(TrapError::Hypervisor(
                "injected binding publication failure".to_owned(),
            ))
        },
    );
    assert!(result.is_err());
    assert_eq!(worker_vcpu, Some(0xfeed));
}

#[test]
fn clone_failure_retirement_is_scheduler_then_kernel_and_never_silent() {
    let (kernel, root) = bootstrap(13_979);
    let published = kernel
        .reserve_thread_clone(
            &root,
            ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(23_979))
        .unwrap()
        .commit()
        .unwrap();
    let child = published.context().unwrap().retain_exact();
    let state = task_state(&child, 79);
    let generation = child
        .thread()
        .publish_initial_task_state(state)
        .expect("publish child runnable");
    let scheduler = Scheduler::new(Arc::clone(&kernel));

    retire_failed_hvpatch_clone_authority(&scheduler, &kernel, &child, generation, |_, _| {})
        .expect("exact child retirement");
    assert!(matches!(
        child.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(
        kernel
            .context(child.task().key().id, child.thread().key().tid)
            .is_err()
    );
    assert!(
        retire_failed_hvpatch_clone_authority(&scheduler, &kernel, &child, generation, |_, _| {},)
            .is_err(),
        "a duplicate or stale retirement must remain observable"
    );
}

#[test]
fn dormant_submission_drop_rolls_back_binding_and_queue_authority() {
    let (kernel, context) = bootstrap(13_994);
    let state = task_state(&context, 94);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Scheduler::new(kernel);
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 94);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");
    drop(dormant);

    assert_eq!(scheduler.queued_len(), 0);
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_err()
    );
    let retry = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            binding,
        )
        .expect("rollback releases exact key and authority");
    drop(retry);
    scheduler.close();
    scheduler.wait_closed();
}

#[test]
fn dormant_submission_rejects_duplicate_exact_key() {
    let (kernel, context) = bootstrap(13_995);
    let state = task_state(&context, 95);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Scheduler::new(kernel);
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 95);
    let first = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare first exact row");
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Root,
                None,
                Arc::clone(context.thread()),
                generation,
                binding,
            )
            .is_err()
    );
    drop(first);
}

#[test]
fn dormant_activation_coalesces_onto_a_preexisting_exact_queue_row() {
    // The run queue holds at most one row per exact (thread, generation),
    // so a row that is already there IS the row this activation wants.
    // Activation therefore coalesces onto it and the binding resolves;
    // what protects against a second submission for the same key is
    // `prepare_submission`'s duplicate-binding check, not the queue.
    let (kernel, context) = bootstrap(13_998);
    let state = task_state(&context, 108);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Scheduler::new(kernel);
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 108);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");
    let foreign = scheduler
        .admit_root(context.thread().key(), generation)
        .expect("inject competing exact authority");
    foreign
        .publish(&scheduler, Arc::clone(context.thread()))
        .expect("inject competing queue row");
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("opened root start gate");
    let proof =
        TaskActivationProof::validate(&context, &state, generation, binding.identity(), start_gate)
            .unwrap();

    dormant
        .activate(&scheduler, Arc::clone(context.thread()), proof)
        .expect("activation coalesces onto the exact row already queued");
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_ok()
    );
    assert_eq!(scheduler.queued_len(), 1);
}

#[test]
fn a_legitimate_wake_before_activation_does_not_reject_the_dormant_submission() {
    // The child/successor task is published to the Kernel as runnable
    // BEFORE its dormant submission is activated, and `activate` releases
    // the binding-directory lock before publishing (4150290e1, the ABBA
    // fix). A real producer that wakes the task in that window queues the
    // exact `(thread, generation)` row first; `publish_unique` then sees
    // its own key and rejects the activation, which every production
    // caller lowers into a guest-fatal `TrapError`.
    //
    // A wake and an activation assert the SAME fact about the SAME exact
    // generation, and the run queue already coalesces by exact key
    // (`runnable_wake_is_idempotent_and_never_duplicates_the_row`), so
    // this must not be an error.
    let (kernel, context) = bootstrap(13_997);
    let state = task_state(&context, 109);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Scheduler::new(kernel);
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 109);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");
    scheduler
        .make_runnable(context.thread().key())
        .expect("a real producer wakes the freshly published task");
    // The wake is durable but its row is held: a dormant submission owns
    // no claimable row (`a_wake_before_activation_leaves_the_dormant_row_
    // unclaimable`).
    assert_eq!(scheduler.queued_len(), 0);
    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("opened root start gate");
    let proof =
        TaskActivationProof::validate(&context, &state, generation, binding.identity(), start_gate)
            .unwrap();

    dormant
        .activate(&scheduler, Arc::clone(context.thread()), proof)
        .expect("a wake-queued exact row must not reject its own activation");
    assert_eq!(scheduler.queued_len(), 1);
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_ok()
    );
}

#[test]
fn a_clone_rollback_tolerates_a_child_that_already_settled() {
    // The second half of the threading residual. Even with the
    // claimability gate closed, `rollback_published_hvpatch_clone`
    // treated ANY refusal from `fail_runnable_exact` as a carrier fault:
    //
    //   carrick: FATAL: authoritative HVPatch clone rollback: fail exact
    //   HVPatch clone runnable: thread execution transition
    //   fail_runnable_generation is invalid from Failed { generation:
    //   ExecutionGeneration(2), reason: SnapshotRestoreFailed }
    //
    // `std::process::abort()` there kills every Linux process in the
    // carrier for a condition that is, at worst, one failed clone. The
    // generation the rollback exists to retire has ALREADY been retired
    // -- terminally, by whoever settled it -- so there is nothing left to
    // fail and nothing that justifies ending the carrier.
    let (kernel, root) = bootstrap(13_993);
    // A cloned thread, the shape the field hit: the child is published to
    // the Kernel as `Runnable { INITIAL }` before its submission
    // activates, and the rollback retires it while its task lives on.
    let context = sibling(&kernel, &root, 23_993);
    let state = task_state(&context, 108);
    let generation = context
        .thread()
        .publish_initial_task_state(state)
        .expect("publish child state");
    let scheduler = Scheduler::new(Arc::clone(&kernel));

    // Something else settled this generation terminally first.
    scheduler
        .fail_runnable_exact(
            context.thread().key(),
            generation,
            carrick_kernel::kernel::objects::ExecutionFailure::SnapshotRestoreFailed,
        )
        .expect("settle the child terminally");

    let retired = std::cell::Cell::new(None);
    let outcome = retire_failed_hvpatch_clone_authority(
        &scheduler,
        &kernel,
        &context,
        generation,
        |thread, generation| retired.set(Some((thread, generation))),
    )
    .expect("an already-settled child must not be a carrier fault");
    assert!(
        matches!(
            outcome,
            super::FailedCloneRetirement::AlreadySettled(
                carrick_kernel::kernel::objects::ThreadExecutionState::Failed { .. }
            )
        ),
        "the rollback must name what it found, not abort: {outcome:?}",
    );
    assert_eq!(
        retired.get(),
        Some((context.thread().key(), generation)),
        "the rollback still retires the child's binding",
    );
}

#[test]
fn a_dropped_dormant_submission_leaves_no_claimable_row_for_its_generation() {
    // The residual of the pre-activation wake window, and the one the
    // claimability gate (119f07e97, ported onto the per-CPU queues by
    // 16e262602) does not cover.
    //
    // `spawn_persistent_hvpatch_clone_thread` publishes the child to the
    // Kernel as Runnable at `ExecutionGeneration::INITIAL`, opens its
    // start gate, and only then activates the dormant submission that
    // owns it. Every error arm between those two points does
    // `drop(dormant)` and then `rollback_published_hvpatch_clone`. That
    // drop removes the binding record AND releases the submission
    // authority, and releasing an authority clears the key's ADMISSION
    // gate -- so for the whole rollback the child would be a
    // Kernel-runnable generation with no binding and no gate. A producer
    // that woke it there (a futex on the tid the clone already copied
    // out, a group signal) enqueued a CLAIMABLE row; an executor claimed
    // it, `resolve` reported "missing exact HVPatch task binding", the
    // worker settled the task `Failed { SnapshotRestoreFailed }`, and the
    // rollback's own `fail_runnable_exact` then found that Failed
    // generation and aborted the carrier:
    //
    //   carrick: FATAL: authoritative HVPatch clone rollback: fail exact
    //   HVPatch clone runnable: thread execution transition
    //   fail_runnable_generation is invalid from Failed { generation:
    //   ExecutionGeneration(2), reason: SnapshotRestoreFailed }
    //
    // (cpython-threading `test_reinit_tls_after_fork`, host load ~30;
    // crash report carrick-2026-09-08-052842.ips names exactly this frame
    // pair.)
    //
    // The reservation `publish_initial_task_state_gated` takes belongs to
    // the thread's FIRST generation rather than to any one authority, so
    // it outlives the `drop(dormant)`. A generation that never published
    // can never resolve, so no wake for it is ever claimable; publication
    // or terminal retirement is the only lift.
    let (kernel, context) = bootstrap(13_994);
    let state = task_state(&context, 109);
    let scheduler = Scheduler::new(kernel);
    // The production order: the child's claimability is reserved before it
    // is Kernel-runnable, and that reservation outlives the authority the
    // rollback drops.
    let generation = scheduler
        .publish_initial_task_state_gated(context.thread(), state.clone())
        .expect("publish child state");
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 109);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant child submission");

    // The rollback arm: the submission dies before it ever activates,
    // while the Kernel thread stays Runnable at this generation.
    drop(dormant);
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            generation,
        )
        .is_err(),
        "the dropped submission's binding is gone, as the rollback intends",
    );

    // A real producer wakes the still-Kernel-runnable generation.
    scheduler
        .make_runnable(context.thread().key())
        .expect("a producer may still wake the published thread");

    let claimable = scheduler.queued_len();
    if claimable != 0 {
        let running = scheduler.take(&executor).expect("claim the queued row");
        let resolved = <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            running.thread_key(),
            running.generation(),
        );
        assert!(
            resolved.is_ok(),
            "an executor claimed a row whose submission never published: {:?}",
            resolved.err(),
        );
    }
    assert_eq!(
        claimable, 0,
        "a never-published generation must never hand an executor a row",
    );

    // And the rollback that follows still retires the generation and
    // drains the queue: a held row is not a stranded one.
    scheduler
        .fail_runnable_exact(
            context.thread().key(),
            generation,
            carrick_kernel::kernel::objects::ExecutionFailure::SnapshotSaveFailed,
        )
        .expect("the rollback owns an unclaimed runnable generation");
    assert_eq!(scheduler.queued_len(), 0);
    scheduler.unregister_executor(&executor).unwrap();
}

#[test]
fn a_wake_before_activation_leaves_the_dormant_row_unclaimable() {
    // The other half of the pre-activation wake window. A fork child, a
    // cloned thread and an exec successor are all published to the Kernel
    // as runnable BEFORE the dormant submission that owns them is
    // activated, so a real producer can wake them in that window and
    // enqueue the exact `(thread, generation)` row. Idempotent
    // publication (50503566a) stops that row from failing its own
    // ACTIVATION -- it does not stop an EXECUTOR from claiming it first.
    //
    // A claim in that window resolves a binding record whose `active` is
    // still false, so `resolve` reports "missing exact HVPatch task
    // binding", the worker fails the task with `SnapshotRestoreFailed`,
    // and the clone rollback aborts the carrier (rc=134, run `hwfix-4`).
    //
    // The row must therefore not be CLAIMABLE until the submission that
    // owns it is published: the wake stays durable, the run queue holds
    // it, and activation releases it.
    let (kernel, context) = bootstrap(13_995);
    let state = task_state(&context, 110);
    let generation = context
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish root state");
    let scheduler = Scheduler::new(kernel);
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&context, &state, 110);
    let dormant = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");
    scheduler
        .make_runnable(context.thread().key())
        .expect("a real producer wakes the freshly published task");

    // Drive the exact order the field hit: wake, then CLAIM, then
    // activate. `take` is only reached when a claimable row exists, so
    // this cannot block once the window is closed.
    let claimable = scheduler.queued_len();
    if claimable != 0 {
        let running = scheduler
            .take(&executor)
            .expect("claim the wake-queued row");
        let resolved = <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            running.thread_key(),
            running.generation(),
        );
        assert!(
            resolved.is_ok(),
            "an executor claimed a row whose submission is still dormant: {:?}",
            resolved.err(),
        );
    }
    assert_eq!(
        claimable, 0,
        "a wake before activation must not publish a claimable row",
    );

    let start_gate = context
        .thread()
        .take_opened_start_gate(generation)
        .expect("opened root start gate");
    let proof =
        TaskActivationProof::validate(&context, &state, generation, binding.identity(), start_gate)
            .unwrap();
    dormant
        .activate(&scheduler, Arc::clone(context.thread()), proof)
        .expect("activation publishes the wake's held row");

    // Activation is publication: the held row becomes claimable exactly
    // once, and the claim now resolves.
    assert_eq!(scheduler.queued_len(), 1);
    let running = scheduler
        .take(&executor)
        .expect("claim the row activation released");
    <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
        directory.as_ref(),
        running.thread_key(),
        running.generation(),
    )
    .expect("an activated submission resolves for its claimant");
    scheduler.settle_runnable(running).unwrap();
    scheduler.unregister_executor(&executor).unwrap();
}

#[test]
fn dormant_submission_activates_all_four_exact_authority_shapes() {
    let (kernel, root) = bootstrap(13_996);
    let sibling = sibling(&kernel, &root, 23_996);
    let first_child = process_child(&kernel, &root, 33_996, "first-child");
    let peer_child = process_child(&kernel, &root, 43_996, "peer-child");
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();

    let root_state = task_state(&root, 96);
    let sibling_state = task_state(&sibling, 97);
    let first_child_state = task_state(&first_child, 98);
    let peer_child_state = task_state(&peer_child, 99);
    let root_generation = root
        .thread()
        .publish_initial_task_state(root_state.clone())
        .unwrap();
    let sibling_generation = sibling
        .thread()
        .publish_initial_task_state(sibling_state.clone())
        .unwrap();
    let first_child_generation = first_child
        .thread()
        .publish_initial_task_state(first_child_state.clone())
        .unwrap();
    let peer_child_generation = peer_child
        .thread()
        .publish_initial_task_state(peer_child_state.clone())
        .unwrap();
    let root_binding = hvpatch_test_binding(&root, &root_state, 96);
    let sibling_binding = hvpatch_test_binding(&sibling, &sibling_state, 97);
    let first_child_binding = hvpatch_test_binding(&first_child, &first_child_state, 98);
    let peer_child_binding = hvpatch_test_binding(&peer_child, &peer_child_state, 99);

    let root_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(root.thread()),
            root_generation,
            Arc::clone(&root_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        root_submission,
        &scheduler,
        &root,
        &root_state,
        root_generation,
        root_binding.as_ref(),
    );
    let root_grant = (root.thread().key(), root_generation);
    let root_authority = directory
        .take_submission_authority(root_grant.0, root_grant.1)
        .expect("worker holds exact root authority during resident quantum");
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::SameTaskSibling { grant: root_grant },
                None,
                Arc::clone(sibling.thread()),
                sibling_generation,
                Arc::clone(&sibling_binding),
            )
            .is_err()
    );
    let reject_descendant = |_, _| {
        Err(TrapError::Hypervisor(
            "worker-held grant test publishes no nested descendant".to_owned(),
        ))
    };
    let worker_submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &reject_descendant,
        current: Some(&root_authority),
        authority: ExecutionLeaseAuthoritySlot::default(),
        exec_replacement: None,
    };

    let sibling_submission = worker_submission
        .prepare_hvpatch_submission(
            &directory,
            TaskSubmissionShape::SameTaskSibling { grant: root_grant },
            Arc::clone(sibling.thread()),
            sibling_generation,
            Arc::clone(&sibling_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        sibling_submission,
        &scheduler,
        &sibling,
        &sibling_state,
        sibling_generation,
        sibling_binding.as_ref(),
    );

    let child_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Descendant { grant: root_grant },
            Some(&root_authority),
            Arc::clone(first_child.thread()),
            first_child_generation,
            Arc::clone(&first_child_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        child_submission,
        &scheduler,
        &first_child,
        &first_child_state,
        first_child_generation,
        first_child_binding.as_ref(),
    );
    let first_child_authority = directory
        .take_submission_authority(first_child.thread().key(), first_child_generation)
        .expect("worker holds exact child authority during resident quantum");

    let peer_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::PeerRoot {
                grant: (first_child.thread().key(), first_child_generation),
            },
            Some(&first_child_authority),
            Arc::clone(peer_child.thread()),
            peer_child_generation,
            Arc::clone(&peer_child_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        peer_submission,
        &scheduler,
        &peer_child,
        &peer_child_state,
        peer_child_generation,
        peer_child_binding.as_ref(),
    );

    assert_eq!(scheduler.queued_len(), 4);
    directory
        .restore_submission_authority(root_authority)
        .expect("restore root authority after resident quantum");
    directory
        .restore_submission_authority(first_child_authority)
        .expect("restore child authority after resident quantum");
}

#[test]
fn dormant_submission_rejects_each_wrong_non_root_authority_shape() {
    let (kernel, root) = bootstrap(13_997);
    let root_sibling = sibling(&kernel, &root, 23_997);
    let first_child = process_child(&kernel, &root, 33_997, "first-child");
    let peer_child = process_child(&kernel, &root, 43_997, "peer-child");
    let scheduler = Scheduler::new(Arc::clone(&kernel));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let root_state = task_state(&root, 100);
    let root_generation = root
        .thread()
        .publish_initial_task_state(root_state.clone())
        .unwrap();
    let root_binding = hvpatch_test_binding(&root, &root_state, 100);
    let root_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(root.thread()),
            root_generation,
            Arc::clone(&root_binding),
        )
        .unwrap();
    activate_hvpatch_test_submission(
        root_submission,
        &scheduler,
        &root,
        &root_state,
        root_generation,
        root_binding.as_ref(),
    );
    let root_grant = (root.thread().key(), root_generation);
    let root_authority = directory
        .take_submission_authority(root_grant.0, root_grant.1)
        .expect("worker-held root grant");

    let first_child_state = task_state(&first_child, 101);
    let first_child_generation = first_child
        .thread()
        .publish_initial_task_state(first_child_state.clone())
        .unwrap();
    let sibling_state = task_state(&root_sibling, 102);
    let sibling_generation = root_sibling
        .thread()
        .publish_initial_task_state(sibling_state.clone())
        .unwrap();
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::SameTaskSibling { grant: root_grant },
                Some(&root_authority),
                Arc::clone(first_child.thread()),
                first_child_generation,
                hvpatch_test_binding(&first_child, &first_child_state, 101),
            )
            .is_err()
    );
    for shape in [
        TaskSubmissionShape::Descendant { grant: root_grant },
        TaskSubmissionShape::PeerRoot { grant: root_grant },
    ] {
        assert!(
            directory
                .prepare_submission(
                    &scheduler,
                    shape,
                    Some(&root_authority),
                    Arc::clone(root_sibling.thread()),
                    sibling_generation,
                    hvpatch_test_binding(&root_sibling, &sibling_state, 102),
                )
                .is_err()
        );
    }

    let first_child_binding = hvpatch_test_binding(&first_child, &first_child_state, 101);
    let first_child_submission = directory
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Descendant { grant: root_grant },
            Some(&root_authority),
            Arc::clone(first_child.thread()),
            first_child_generation,
            Arc::clone(&first_child_binding),
        )
        .expect("correct descendant shape remains usable after rejection");
    activate_hvpatch_test_submission(
        first_child_submission,
        &scheduler,
        &first_child,
        &first_child_state,
        first_child_generation,
        first_child_binding.as_ref(),
    );
    let first_child_authority = directory
        .take_submission_authority(first_child.thread().key(), first_child_generation)
        .expect("worker-held child grant");

    let child_sibling = sibling(&kernel, &first_child, 53_997);
    let child_sibling_state = task_state(&child_sibling, 106);
    let child_sibling_generation = child_sibling
        .thread()
        .publish_initial_task_state(child_sibling_state.clone())
        .unwrap();
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Descendant { grant: root_grant },
                Some(&root_authority),
                Arc::clone(child_sibling.thread()),
                child_sibling_generation,
                hvpatch_test_binding(&child_sibling, &child_sibling_state, 106),
            )
            .is_err()
    );

    let peer_state = task_state(&peer_child, 105);
    let peer_generation = peer_child
        .thread()
        .publish_initial_task_state(peer_state.clone())
        .unwrap();
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Descendant {
                    grant: (first_child.thread().key(), first_child_generation),
                },
                Some(&first_child_authority),
                Arc::clone(peer_child.thread()),
                peer_generation,
                hvpatch_test_binding(&peer_child, &peer_state, 105),
            )
            .is_err()
    );
    let peer_sibling = sibling(&kernel, &peer_child, 63_997);
    let peer_sibling_state = task_state(&peer_sibling, 107);
    let peer_sibling_generation = peer_sibling
        .thread()
        .publish_initial_task_state(peer_sibling_state.clone())
        .unwrap();
    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::PeerRoot {
                    grant: (first_child.thread().key(), first_child_generation),
                },
                Some(&first_child_authority),
                Arc::clone(peer_sibling.thread()),
                peer_sibling_generation,
                hvpatch_test_binding(&peer_sibling, &peer_sibling_state, 107),
            )
            .is_err()
    );
    directory
        .restore_submission_authority(root_authority)
        .expect("restore root authority");
    directory
        .restore_submission_authority(first_child_authority)
        .expect("restore child authority");
}

#[test]
fn dormant_root_submission_rejects_a_process_child_authority_shape() {
    let (kernel, root) = bootstrap(13_992);
    let child = process_child(&kernel, &root, 23_992, "not-root");
    let state = task_state(&child, 92);
    let generation = child
        .thread()
        .publish_initial_task_state(state.clone())
        .expect("publish child state");
    let scheduler = Scheduler::new(kernel);
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    let binding = hvpatch_test_binding(&child, &state, 92);

    assert!(
        directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Root,
                None,
                Arc::clone(child.thread()),
                generation,
                binding,
            )
            .is_err()
    );
}

pub(super) fn enqueue_root(
    scheduler: &Arc<Scheduler>,
    context: &KernelContext,
    generation: ExecutionGeneration,
) -> SubmissionAuthority {
    let authority = scheduler
        .admit_root(context.thread().key(), generation)
        .expect("admit root");
    authority
        .publish(scheduler, Arc::clone(context.thread()))
        .expect("publish root");
    authority
}

// Pool tests choose their CPU topology independently of the host and env.
pub(super) fn single_cpu_scheduler(kernel: Arc<Kernel>) -> Scheduler {
    Scheduler::new_with_policy(kernel, Arc::new(GuestCpuPolicy::new(1)))
}

fn config(workers: usize) -> ExecutorPoolConfig {
    ExecutorPoolConfig {
        bound_workers: workers,
        spare_executors: 0,
        vcpu_ceiling: workers + 1,
        reserve: 1,
    }
}

/// kernel.scheduler.runnable-progress: affinity must never name an unserved CPU.
#[test]
fn insufficient_bound_workers_cannot_strand_a_pinned_task() {
    let (kernel, root) = bootstrap(14_006);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(4)),
    ));
    root.thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(3)));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(303, [Step::Exit]);
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    binding.notify_on_terminal_settlement(settled_tx);
    factory.install(&root, Arc::clone(&binding));
    let generation = publish(&root, 303);
    match ExecutorPool::start(
        config(2),
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    ) {
        Err(error) => {
            assert_eq!(
                error.config_error(),
                Some(&super::ExecutorPoolConfigError::InsufficientBoundWorkers {
                    bound_workers: 2,
                    guest_cpus: 4,
                })
            );
            assert_eq!(factory.create_calls.load(Ordering::SeqCst), 0);
            assert!(!scheduler.is_preemption_driver_attached());
            assert!(factory.scheduler.lock().upgrade().is_none());
        }
        Ok(pool) => {
            let authority = enqueue_root(&scheduler, &root, generation);
            let settled = settled_rx.recv_timeout(Duration::from_secs(5));
            if settled.is_err() {
                scheduler
                    .fail_runnable_exact(
                        root.thread().key(),
                        generation,
                        ExecutionFailure::SnapshotRestoreFailed,
                    )
                    .expect("cancel the stranded generation before shutdown");
            }
            drop(authority);
            pool.shutdown()
                .expect("clean shutdown after bounded observation");
            assert!(
                settled.is_ok(),
                "CPU 3 task stranded: four scheduler CPUs but only two bound workers; progress={}",
                binding.progress.load(Ordering::SeqCst)
            );
            panic!("an insufficient pool must be rejected before startup");
        }
    }
}

#[test]
fn pool_admission_covers_overrides_ceilings_reserves_and_small_hosts() {
    // guest CPUs, env value, backend ceiling, reserve, spares, effective bound count
    for (cpus, value, ceiling, reserve, spares, bound) in [
        (4, Some("2"), 16, 0, 8, 2), // spares cannot serve missing CPUs
        (4, None, 2, 0, 8, 2),       // backend caps the default request
        (4, Some("8"), 5, 2, 0, 3),  // reserve caps an explicit request
        (1, None, 1, 1, 0, 0),       // reserve consumes the entire budget
        (4, Some("0"), 16, 0, 0, 1),
        (1, None, 1, 0, 0, 1),
        (2, None, 2, 0, 4, 2), // two-performance-core hosted runner
        (2, Some("invalid"), 6, 0, 0, 2),
        (2, Some(" 2 "), 6, 0, 0, 2),
        (2, Some("4"), 6, 0, 0, 4), // several workers may share a CPU
        (4, None, 12, 0, 8, 4),
    ] {
        let (kernel, root) = bootstrap(14_007);
        let scheduler = Arc::new(Scheduler::new_with_policy(
            kernel,
            Arc::new(GuestCpuPolicy::new(cpus)),
        ));
        root.thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new((cpus - 1) as u32)));
        let factory = Arc::new(FakeFactory::default());
        let binding = FakeBinding::new(304, [Step::Exit]);
        let (tx, rx) = std::sync::mpsc::channel();
        binding.notify_on_terminal_settlement(tx);
        factory.install(&root, binding);
        let generation = publish(&root, 304);
        let config = ExecutorPoolConfig {
            bound_workers: super::pool::bound_executors_from_value(cpus, value),
            spare_executors: spares,
            vcpu_ceiling: ceiling,
            reserve,
        };
        assert_eq!(config.bound_worker_count().unwrap(), bound);
        let started = ExecutorPool::start(
            config,
            Arc::clone(&scheduler),
            Arc::clone(&factory),
            Arc::clone(&factory),
            ExecutorBoundaryAudit::production(),
        );
        if bound < cpus {
            let error = started.expect_err("every guest CPU needs a bound worker");
            assert_eq!(
                error.config_error(),
                Some(&super::ExecutorPoolConfigError::InsufficientBoundWorkers {
                    bound_workers: bound,
                    guest_cpus: cpus,
                })
            );
            assert_eq!(factory.create_calls.load(Ordering::SeqCst), 0);
            assert!(!scheduler.is_preemption_driver_attached());
            assert!(factory.scheduler.lock().upgrade().is_none());
            // Rejection leaves the scheduler usable, with the original policy.
            let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), cpus);
            let authority = enqueue_root(&scheduler, &root, generation);
            let settled = rx.recv_timeout(Duration::from_secs(5));
            drop(authority);
            pool.shutdown().unwrap();
            settled.expect("highest policy CPU runs after correcting the pool");
        } else {
            let pool = started.expect("servable topology starts");
            let authority = enqueue_root(&scheduler, &root, generation);
            let settled = rx.recv_timeout(Duration::from_secs(5));
            drop(authority);
            pool.shutdown().unwrap();
            settled.expect("highest policy CPU is served");
        }
        assert_eq!(scheduler.cpu_count(), cpus, "never clamp the policy");
    }
}

fn start_pool(
    scheduler: Arc<Scheduler>,
    factory: Arc<FakeFactory>,
    workers: usize,
) -> ExecutorPool<FakeFactory, FakeFactory> {
    ExecutorPool::start(
        config(workers),
        scheduler,
        Arc::clone(&factory),
        factory,
        ExecutorBoundaryAudit::production(),
    )
    .expect("start executor pool")
}

/// #2955: a vCPU stopped inside a ring section keeps the lock it held. The
/// pool records the stop once every worker has joined and before its last
/// cancellation, so no later teardown waits for that vCPU, and none earlier
/// gives up on one that still runs.
#[test]
fn shutdown_records_the_guest_stop_between_the_joins_and_the_last_teardown() {
    let (kernel, _root) = bootstrap(15_102);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        Arc::clone(&kernel),
        Arc::new(GuestCpuPolicy::new(1)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let ipc = kernel.ipc().expect("kernel IPC authority");
    *factory.stop_probe.lock() = Some(Arc::clone(&ipc));
    let pool = start_pool(scheduler, Arc::clone(&factory), 1);
    assert!(!ipc.region().guest_stopped());
    pool.shutdown().expect("clean shutdown");
    assert!(ipc.region().guest_stopped());
    assert_eq!(*factory.stopped_at_cancel.lock(), [false, true]);
}

// Exercise the real pool's failure/exit, owner-thread destruction and joins;
// only hardware creation is replaced by production topology admission.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn carrier_pool_drain_fixture(
    topology: Arc<carrick_vmm_hvf::trap::VcpuTopologyTestFixture>,
    fail: bool,
) -> impl FnOnce() -> Result<(), carrick_kernel::run_result::RuntimeError> {
    let (kernel, root) = bootstrap(if fail { 19_901 } else { 19_902 });
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory {
        topology: Some(Arc::clone(&topology)),
        ..FakeFactory::default()
    });
    factory.install(
        &root,
        FakeBinding::new(901, [if fail { Step::FailRun } else { Step::Exit }]),
    );
    let pool = start_pool(Arc::clone(&scheduler), factory, 1);
    topology.first_run().expect("fixture first run");
    let authority = enqueue_root(&scheduler, &root, publish(&root, 901));
    drop(authority);
    move || {
        topology.begin_teardown();
        let result = pool.shutdown();
        let report = match &result {
            Ok(report) => report,
            Err(error) => error.report(),
        };
        assert_eq!(report.created(), 1);
        assert_eq!(report.destroyed(), 1);
        assert_eq!(report.joined(), 1);
        assert!(
            matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Failed { .. }
            ) == fail
        );
        result.map(|_| ()).map_err(|error| {
            carrick_kernel::run_result::RuntimeError::Configuration(error.to_string())
        })
    }
}

#[test]
fn host_wait_lends_the_only_cpu_through_the_executor_submission_interface() {
    let (kernel, root) = bootstrap(15_100);
    let sibling = sibling(&kernel, &root, 25_100);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(1)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let waiting = FakeBinding::new(301, [Step::HostWait]);
    let replacement = FakeBinding::new(302, [Step::Exit]);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    *waiting.host_wait_entered.lock() = Some(entered_tx);
    *waiting.host_wait_release.lock() = Some(release_rx);
    replacement.notify_on_terminal_settlement(settled_tx);
    factory.install(&root, Arc::clone(&waiting));
    factory.install(&sibling, Arc::clone(&replacement));
    let root_generation = publish(&root, 301);
    let sibling_generation = publish(&sibling, 302);
    let pool = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 1,
            vcpu_ceiling: 3,
            reserve: 1,
        },
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .expect("start one CPU with one spare");
    let root_authority = enqueue_root(&scheduler, &root, root_generation);
    let entered = entered_rx.recv_timeout(Duration::from_secs(5));
    if entered.is_err() {
        let _ = release_tx.send(());
        drop(root_authority);
        let shutdown = pool.shutdown();
        panic!("runtime supplies no host-wait authority: {entered:?}; shutdown: {shutdown:?}");
    }
    let sibling_authority = enqueue_root(&scheduler, &sibling, sibling_generation);
    let progressed = settled_rx.recv_timeout(Duration::from_secs(5));
    let _ = release_tx.send(());
    drop(root_authority);
    drop(sibling_authority);
    let shutdown = pool.shutdown();
    entered.expect("runtime supplies exact host-wait authority");
    progressed.expect("spare must settle sibling while original host call is blocked");
    shutdown.expect("clean shutdown after handoff");
    assert_eq!(waiting.progress.load(Ordering::SeqCst), 1);
    assert_eq!(replacement.progress.load(Ordering::SeqCst), 1);
}

/// kernel.scheduler.host-wait-handoff: a saved replacement must return its
/// borrowed P before detached MM retirement, which can wait for the original
/// executor's owner-thread ASID acknowledgement. An invalidation gate makes that dependency
/// deterministic without leaving the red test deadlocked.
#[test]
fn saved_replacement_returns_host_wait_slot_before_terminal_retirement() {
    let (process, replacement_context) = crate::hvpatch::process_context_for_tests(15_110);
    let kernel = Arc::clone(replacement_context.kernel());
    let waiting_context = sibling(&kernel, &replacement_context, 25_110);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(1)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let waiting = FakeBinding::new(311, [Step::HostWait]);
    let replacement = FakeBinding::new(312, [Step::Exit]);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    *waiting.host_wait_entered.lock() = Some(entered_tx);
    *waiting.host_wait_release.lock() = Some(release_rx);
    waiting.notify_on_terminal_settlement(settled_tx);
    let (cleanup_tx, cleanup_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    *factory.invalidation_gate.lock() = Some(cleanup_tx);
    *factory.invalidation_resume.lock() = Some(finish_rx);
    factory.install(&waiting_context, Arc::clone(&waiting));
    factory.install(&replacement_context, Arc::clone(&replacement));
    let waiting_generation = publish(&waiting_context, 311);
    let replacement_generation = publish(&replacement_context, 312);
    let pool = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 1,
            vcpu_ceiling: 3,
            reserve: 1,
        },
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .expect("one CPU with one spare");
    process
        .stage1_mm_lease()
        .unwrap()
        .begin_asid_load()
        .unwrap()
        .mark_resident()
        .unwrap();
    let tid = ThreadId::from_guest_supplied_tid(replacement_context.thread().key().tid.raw());
    *replacement.pending_address_space_retirement.lock() = Some(
        process
            .begin_address_space_retirement(0, tid, None)
            .expect("pending retirement"),
    );
    let waiting_authority = enqueue_root(&scheduler, &waiting_context, waiting_generation);
    let entered = entered_rx.recv_timeout(Duration::from_secs(2));
    let replacement_authority =
        enqueue_root(&scheduler, &replacement_context, replacement_generation);
    let at_cleanup = cleanup_rx.recv_timeout(Duration::from_secs(2));
    release_tx.send(()).expect("finish external host operation");
    let resumed_before_cleanup = settled_rx.recv_timeout(Duration::from_secs(2));
    // Always release the artificial retirement dependency before asserting red.
    let _ = finish_tx.send(());
    drop(waiting_authority);
    drop(replacement_authority);
    let shutdown = pool.shutdown();
    entered.expect("original executor must lend its CPU");
    at_cleanup.expect("replacement must save and reach owner-thread ASID invalidation");
    shutdown.expect("both exact execution claims settle and workers join");
    resumed_before_cleanup.expect("saved replacement held borrowed P across terminal retirement");
    let census = scheduler.host_wait_census().expect("host-wait census");
    assert_eq!(census.entered, 1);
    assert_eq!(census.resumed, 1);
    assert!(census.slots.is_empty());
}

#[test]
fn saved_host_wait_slot_release_rejects_live_and_foreign_execution_claims() {
    let (kernel, context) = bootstrap(15_111);
    let scheduler = Scheduler::new(Arc::clone(&kernel));
    let (other_kernel, _) = bootstrap(15_112);
    let foreign = Scheduler::new(other_kernel);
    let registration = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    publish(&context, 313);
    scheduler.make_runnable(context.thread().key()).unwrap();
    let running = scheduler.take(&registration).unwrap();
    assert!(
        scheduler
            .release_saved_host_wait_slot(&running, None)
            .is_err()
    );
    scheduler.begin_switch_out(&running).unwrap();
    assert!(
        foreign
            .release_saved_host_wait_slot(&running, None)
            .is_err()
    );
    scheduler
        .release_saved_host_wait_slot(&running, None)
        .unwrap();
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&registration).unwrap();
}

#[test]
fn a_second_pool_on_one_kernel_cannot_replace_the_debug_owner() {
    let (kernel, _root) = bootstrap(14_005);
    let first_scheduler = Arc::new(single_cpu_scheduler(Arc::clone(&kernel)));
    let first_factory = Arc::new(FakeFactory::default());
    let first_pool = start_pool(first_scheduler, first_factory, 1);

    let second_scheduler = Arc::new(single_cpu_scheduler(kernel));
    let second_factory = Arc::new(FakeFactory::default());
    let error = ExecutorPool::start(
        config(1),
        second_scheduler,
        Arc::clone(&second_factory),
        second_factory,
        ExecutorBoundaryAudit::production(),
    )
    .expect_err("a carrier cannot publish a second executor debug owner");
    assert!(
        error.to_string().contains("already registered"),
        "unexpected failure: {error}",
    );

    first_pool.shutdown().expect("first pool remains healthy");
}

#[test]
fn pool_size_is_bounded_and_zero_host_capacity_fails_before_creation() {
    // The per-CPU set is capped by the backend's vCPU budget.
    assert_eq!(
        ExecutorPoolConfig {
            bound_workers: 12,
            spare_executors: 0,
            vcpu_ceiling: 8,
            reserve: 2,
        }
        .bound_worker_count()
        .unwrap(),
        6
    );
    assert_eq!(
        ExecutorPoolConfig {
            bound_workers: 0,
            spare_executors: 0,
            vcpu_ceiling: 8,
            reserve: 99,
        }
        .bound_worker_count()
        .unwrap(),
        0
    );
    assert!(
        ExecutorPoolConfig {
            bound_workers: 8,
            spare_executors: 0,
            vcpu_ceiling: 0,
            reserve: 0,
        }
        .executor_count()
        .is_err()
    );
}

#[test]
fn spares_take_only_what_the_vcpu_budget_leaves_after_the_guest_cpus() {
    let config = ExecutorPoolConfig {
        bound_workers: 4,
        spare_executors: 8,
        vcpu_ceiling: 60,
        reserve: 0,
    };
    assert_eq!(config.bound_worker_count().unwrap(), 4);
    assert_eq!(config.spare_worker_count().unwrap(), 8);
    assert_eq!(config.executor_count().unwrap(), 12);

    // A tight ceiling spends it on guest CPUs first; spares get the rest.
    let tight = ExecutorPoolConfig {
        bound_workers: 4,
        spare_executors: 8,
        vcpu_ceiling: 6,
        reserve: 0,
    };
    assert_eq!(tight.bound_worker_count().unwrap(), 4);
    assert_eq!(tight.spare_worker_count().unwrap(), 2);

    // The `=0` bisection hatch really yields no spares.
    let none = ExecutorPoolConfig {
        spare_executors: 0,
        ..config
    };
    assert_eq!(none.spare_worker_count().unwrap(), 0);
    assert_eq!(none.executor_count().unwrap(), 4);
}

#[test]
fn creation_is_transactional_and_every_created_vcpu_dies_on_its_owner_worker() {
    let caller = thread::current().id();
    let (kernel, _) = bootstrap(14_001);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.fail_create_call.store(3, Ordering::SeqCst);
    let error = ExecutorPool::start(
        config(4),
        scheduler,
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .expect_err("third create must abort startup");
    assert_eq!(error.configured_workers(), 4);
    let events = factory.events.lock().clone();
    let creates: Vec<_> = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Create)
        .collect();
    let destroys: Vec<_> = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Destroy)
        .collect();
    assert_eq!(creates.len(), 3);
    assert_eq!(destroys.len(), 2);
    assert!(creates.iter().all(|event| event.host_thread != caller));
    for destroy in destroys {
        let create = creates
            .iter()
            .find(|event| event.executor == destroy.executor)
            .expect("matching create");
        assert_eq!(create.host_thread, destroy.host_thread);
    }
}

#[test]
fn multi_worker_initial_audit_panic_returns_transactionally_and_destroys_every_created_backend() {
    let caller = thread::current().id();
    let (kernel, _) = bootstrap(14_005);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.panic_initial_audit_call.store(2, Ordering::SeqCst);
    let gate = Arc::new(Barrier::new(2));
    *factory.initial_audit_gate.lock() = Some(Arc::clone(&gate));
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let start_factory = Arc::clone(&factory);
    let starter = thread::spawn(move || {
        let result = ExecutorPool::start(
            config(3),
            scheduler,
            Arc::clone(&start_factory),
            start_factory,
            ExecutorBoundaryAudit::production(),
        );
        result_tx
            .send(result.is_err())
            .expect("publish startup result");
    });
    gate.wait();
    assert_eq!(
        result_rx.recv_timeout(Duration::from_secs(1)),
        Ok(true),
        "initial audit panic must not strand startup behind other worker senders"
    );
    starter.join().expect("join pool starter");

    let events = factory.events.lock().clone();
    let creates: Vec<_> = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Create)
        .collect();
    let destroys: Vec<_> = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Destroy)
        .collect();
    assert_eq!(creates.len(), 2);
    assert_eq!(destroys.len(), 2);
    assert!(creates.iter().all(|event| event.host_thread != caller));
    for create in creates {
        let destroy = destroys
            .iter()
            .find(|event| event.executor == create.executor)
            .expect("created backend must be destroyed during rollback");
        assert_eq!(create.host_thread, destroy.host_thread);
    }
}

#[test]
fn sequential_generations_reuse_one_executor_and_migration_follows_save() {
    let (kernel, first) = bootstrap(14_010);
    let second = sibling(&kernel, &first, 24_010);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let first_binding = FakeBinding::new(10, [Step::Yield, Step::Exit]);
    let second_binding = FakeBinding::new(20, [Step::Exit]);
    factory.install(&first, first_binding);
    factory.install(&second, second_binding);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_authority = enqueue_root(&scheduler, &first, publish(&first, 10));
    let second_authority = enqueue_root(&scheduler, &second, publish(&second, 20));
    drop((first_authority, second_authority));
    let report = pool.shutdown().expect("clean shutdown");
    assert_eq!(report.created(), 1);
    assert_eq!(report.destroyed(), 1);
    let events = factory.events.lock();
    let loaded: Vec<_> = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Load)
        .collect();
    assert_eq!(loaded.len(), 3);
    assert_eq!(
        loaded
            .iter()
            .map(|event| event.executor)
            .collect::<BTreeSet<_>>()
            .len(),
        1
    );
    assert!(factory.concurrent_loads.lock().is_empty());
    let first_loads: Vec<_> = loaded
        .iter()
        .filter(|event| {
            event
                .task
                .is_some_and(|(key, _)| key == first.thread().key())
        })
        .collect();
    assert_eq!(first_loads.len(), 2);
    let save_position = events
        .iter()
        .position(|event| {
            event.kind == BackendEventKind::Save
                && event
                    .task
                    .is_some_and(|(key, _)| key == first.thread().key())
        })
        .unwrap();
    let reload_position = events
        .iter()
        .rposition(|event| {
            event.kind == BackendEventKind::Load
                && event
                    .task
                    .is_some_and(|(key, _)| key == first.thread().key())
        })
        .unwrap();
    assert!(save_position < reload_position);
}

#[test]
fn hvpatch_binding_rollover_publishes_exact_successor_before_retiring_predecessor() {
    struct ExitJob;
    impl crate::vcpu_loop::continuation::PersistentQuantumJob for ExitJob {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            ExecutorExit::Exited
        }
    }

    let (kernel, context) = bootstrap(14_011);
    let first = publish(&context, 11);
    let scheduler = Scheduler::new(kernel);
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    scheduler.make_runnable(context.thread().key()).unwrap();
    let running = scheduler.take(&executor).unwrap();
    scheduler.settle_runnable(running).unwrap();
    let successor = context.thread().execution_state().generation().unwrap();
    assert_eq!(successor.raw(), first.raw() + 1);

    let completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let binding = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: context.shared().mm().id().raw(),
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            completion,
        )),
        Box::new(17_u64),
    ));
    let directory =
        TaskBindingDirectory::<crate::vcpu_loop::continuation::HvpatchTaskBinding>::default();
    directory
        .publish(context.thread().key(), first, Arc::clone(&binding))
        .unwrap();
    directory
        .rollover_exact(context.thread().key(), first, successor)
        .unwrap();
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            &directory,
            context.thread().key(),
            first,
        )
        .is_err()
    );
    let resolved = <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
        &directory,
        context.thread().key(),
        successor,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&resolved, &binding));
    let successor_running = scheduler.take(&executor).unwrap();
    scheduler.settle_exited(successor_running).unwrap();
    scheduler.unregister_executor(&executor).unwrap();
    scheduler.close();
    scheduler.wait_closed();
}

#[test]
fn shutdown_cancels_dormant_exact_binding_and_completes_once() {
    struct BlockedJob;
    impl crate::vcpu_loop::continuation::PersistentQuantumJob for BlockedJob {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            ExecutorExit::Blocked(BlockedReason::HostWait)
        }
    }

    let (kernel, context) = bootstrap(14_014);
    let generation = publish(&context, 14);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();
    let completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let binding = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: context.shared().mm().id().raw(),
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(BlockedJob),
            completion.clone(),
        )),
        Box::new(14_u64),
    ));
    directory
        .publish(context.thread().key(), generation, binding)
        .unwrap();
    let authority = scheduler
        .admit_root(context.thread().key(), generation)
        .unwrap();
    directory
        .install_root_authority(&scheduler, Arc::clone(context.thread()), authority)
        .unwrap();

    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let running = scheduler.take(&executor).unwrap();
    scheduler.close();
    assert_eq!(
        directory
            .cancel_dormant(&scheduler, ExecutionFailure::SnapshotRestoreFailed)
            .unwrap(),
        0,
        "pre-join cancellation may observe the still-running predecessor"
    );
    scheduler
        .settle_blocked(running, BlockedReason::HostWait)
        .unwrap();
    let blocked_generation = context.thread().execution_state().generation().unwrap();
    assert!(!completion.is_finished());
    scheduler.unregister_executor(&executor).unwrap();

    assert_eq!(
        directory
            .cancel_dormant(&scheduler, ExecutionFailure::SnapshotRestoreFailed)
            .unwrap(),
        1
    );
    assert_eq!(
        directory
            .cancel_dormant(&scheduler, ExecutionFailure::SnapshotRestoreFailed)
            .unwrap(),
        0,
        "terminal completion and retirement are exact-once"
    );
    scheduler.wait_closed();
    assert!(completion.is_finished());
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            directory.as_ref(),
            context.thread().key(),
            blocked_generation,
        )
        .is_err()
    );
}

#[test]
fn exec_replacement_keeps_worker_identity_and_swaps_thread_mm_asid_binding() {
    struct ExitJob;
    impl crate::vcpu_loop::continuation::PersistentQuantumJob for ExitJob {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            ExecutorExit::Exited
        }
    }

    let (kernel, context) = bootstrap(14_016);
    let old_mm = context.shared().mm().id();
    let old_generation = publish(&context, 16);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let directory = Arc::new(TaskBindingDirectory::<
        crate::vcpu_loop::continuation::HvpatchTaskBinding,
    >::default());
    directory.install_scheduler(&scheduler).unwrap();
    let completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let old_binding = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: old_mm,
            asid_generation: old_mm.raw(),
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            completion,
        )),
        Box::new(16_u64),
    ));
    directory
        .publish(
            context.thread().key(),
            old_generation,
            Arc::clone(&old_binding),
        )
        .unwrap();
    let authority = scheduler
        .admit_root(context.thread().key(), old_generation)
        .unwrap();
    directory
        .install_root_authority(&scheduler, Arc::clone(context.thread()), authority)
        .unwrap();
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let registration = scheduler.register_executor(worker.clone()).unwrap();
    let mut running = scheduler.take(&registration).unwrap();
    let worker_id = running.executor();
    let predecessor_authority = directory
        .take_submission_authority(context.thread().key(), old_generation)
        .expect("running generation authority");

    let prepared = kernel
        .prepare_exec_with_registry_id(
            &context,
            ThreadId::synthetic_for_tests(114_016),
            kernel.issue_exec_mm().unwrap(),
            None,
        )
        .unwrap();
    let old_lease = running.take_lease();
    context.thread().exit_from_executor(old_lease).unwrap();
    let committed = kernel.commit_exec_transition(prepared, None).unwrap();
    let committed_context = committed.context().retain_exact();
    let new_mm = committed_context.shared().mm().id();
    let committed = committed
        .attach_successor_asid_generation(new_mm, new_mm.raw())
        .unwrap();
    assert_ne!(new_mm, old_mm);
    let new_generation = committed_context
        .thread()
        .publish_initial_task_state(task_state(&committed_context, 17))
        .unwrap();
    let new_lease = committed_context
        .thread()
        .claim_runnable(worker_id)
        .unwrap();
    let identity = TaskLoadIdentity {
        abi: carrick_abi::LinuxGuestAbi::Aarch64,
        version: 1,
        mm: new_mm,
        asid_generation: new_mm.raw(),
    };
    let replacement_record = scheduler
        .retarget_running_exec(&mut running, committed, new_lease, |transition| {
            directory.replace_exec(
                &scheduler,
                ExecBindingTransition {
                    predecessor_thread: context.thread().key(),
                    predecessor_generation: old_generation,
                    successor: super::ExecSuccessorRequest {
                        thread: transition.successor_thread,
                        generation: new_generation,
                        identity,
                        custody: None,
                        context: transition.context().retain_exact(),
                    },
                    authority: Some(predecessor_authority),
                },
            )
        })
        .unwrap();
    let super::ExecBindingReplacement {
        binding: replacement_binding,
        authority: replacement_authority,
    } = replacement_record;
    directory
        .restore_submission_authority(
            replacement_authority.expect("exec retains exact successor authority"),
        )
        .unwrap();

    assert_eq!(running.executor(), worker_id);
    assert_eq!(running.thread_key(), committed_context.thread().key());
    assert_eq!(running.generation(), new_generation);
    assert_eq!(replacement_binding.identity(), identity);
    assert!(!Arc::ptr_eq(&replacement_binding, &old_binding));
    assert!(
        directory
            .resolve(context.thread().key(), old_generation)
            .is_err()
    );
    assert!(Arc::ptr_eq(
        &directory
            .resolve(committed_context.thread().key(), new_generation)
            .unwrap(),
        &replacement_binding
    ));
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    assert!(
        !worker.need_resched.load(Ordering::Acquire),
        "retired predecessor cannot kick its exec successor"
    );
    committed_context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    let successor_kicked = worker.need_resched.load(Ordering::Acquire);
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&registration).unwrap();
    scheduler.close();
    scheduler.wait_closed();
    assert!(
        successor_kicked,
        "the running exec successor must own the affinity kick capability"
    );
}

#[test]
fn compute_bound_preemption_reaches_the_exact_live_hardware_kick() {
    #[derive(Clone)]
    struct CountingKick(Arc<AtomicUsize>);
    impl carrick_hal::VcpuKick for CountingKick {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (kernel, first) = bootstrap(14_012);
    let second = sibling(&kernel, &first, 24_012);
    publish(&first, 12);
    publish(&second, 13);
    let scheduler = Scheduler::new(kernel);
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let executor = scheduler.register_executor(worker.clone()).unwrap();
    scheduler.make_runnable(first.thread().key()).unwrap();
    let running = scheduler.take(&executor).unwrap();
    let kicks = Arc::new(AtomicUsize::new(0));
    let owner = super::current_owner_thread_port();
    let wrong_owner = owner.wrapping_add(1).max(1);
    assert!(
        !worker.publish_hardware(
            super::ExactHardwareKick::new(
                Box::new(CountingKick(Arc::clone(&kicks))),
                12,
                wrong_owner,
            )
            .unwrap()
        )
    );
    assert!(
        worker.publish_hardware(
            super::ExactHardwareKick::new(Box::new(CountingKick(Arc::clone(&kicks))), 12, owner,)
                .unwrap()
        )
    );
    assert!(
        !worker.publish_hardware(
            super::ExactHardwareKick::new(Box::new(CountingKick(Arc::clone(&kicks))), 12, owner,)
                .unwrap()
        ),
        "exact hardware identity is publish-once for one loaded binding"
    );
    scheduler.make_runnable(second.thread().key()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert_eq!(scheduler.request_preemption(), 1);
    assert_eq!(kicks.load(Ordering::SeqCst), 1);
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&executor).unwrap();
}

#[test]
fn worker_hardware_identity_is_create_owned_across_idle_load_save_and_shutdown() {
    #[derive(Clone)]
    struct CountingKick(Arc<AtomicUsize>);
    impl carrick_hal::VcpuKick for CountingKick {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (kernel, context) = bootstrap(14_249);
    publish(&context, 97);
    let scheduler = Scheduler::new(kernel);
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let owner = super::current_owner_thread_port();
    let kicks = Arc::new(AtomicUsize::new(0));

    // HVF's first valid hv_vcpu_t is zero. Absence is represented by the
    // Option/result capability, never by rejecting that numeric identity.
    let hardware =
        super::ExactHardwareKick::new(Box::new(CountingKick(Arc::clone(&kicks))), 0, owner)
            .expect("raw HVF vCPU zero is an exact live identity");
    assert!(
        worker.publish_hardware(hardware),
        "factory publishes hardware while the worker is still idle"
    );

    let registration = scheduler.register_executor(worker.clone()).unwrap();
    scheduler.make_runnable(context.thread().key()).unwrap();
    let first = scheduler.take(&registration).unwrap();
    assert_eq!(worker.hardware.lock().as_ref().unwrap().raw_vcpu_id, 0);
    scheduler.settle_runnable(first).unwrap();
    assert_eq!(
        worker.hardware.lock().as_ref().unwrap().raw_vcpu_id,
        0,
        "save/unbind must retain worker-owned hardware"
    );

    let second = scheduler.take(&registration).unwrap();
    assert_eq!(worker.hardware.lock().as_ref().unwrap().raw_vcpu_id, 0);
    scheduler.settle_exited(second).unwrap();
    assert_eq!(
        worker.hardware.lock().as_ref().unwrap().raw_vcpu_id,
        0,
        "idle worker retains the same kick until shutdown"
    );
    assert!(
        super::ExactHardwareKick::new(Box::new(CountingKick(kicks)), 0, 0).is_err(),
        "a missing Mach owner identity still fails closed"
    );

    let source = include_str!("../executor.rs");
    let worker_main = source
        .split("fn executor_worker")
        .nth(1)
        .and_then(|tail| tail.split("fn terminal_drain").next())
        .expect("worker lifecycle");
    assert!(
        worker_main.find("backend.hardware_kick()").unwrap()
            < worker_main.find("boundary.audit_clean").unwrap(),
        "hardware must publish once at create before the idle audit"
    );
    let run_loop = source
        .split("fn run_executor_loop")
        .nth(1)
        .and_then(|tail| tail.split("fn service_owner_thread_commands").next())
        .expect("worker run loop");
    assert_eq!(
        run_loop.matches("publish_hardware").count(),
        0,
        "task load must not republish worker-owned hardware"
    );
    let pool_source = include_str!("pool.rs");
    let unbind = pool_source
        .split("fn unbind(&self, binding: ExecutorBinding)")
        .nth(1)
        .and_then(|tail| tail.split("fn rebind_exact_with").next())
        .expect("kick unbind");
    assert!(
        !unbind.contains("hardware.lock().take()"),
        "task save/unbind must not clear worker hardware"
    );

    worker.hardware.lock().take().expect("shutdown owns kick");
    scheduler.unregister_executor(&registration).unwrap();
    scheduler.close();
    scheduler.wait_closed();
}

/// RED-FIRST RECEIPT for the reaped-settlement publication.
///
/// A yield whose target is reaped in flight settles cleanly — round 3 and
/// round 4 fixed that — but the job the thread owns is left with NO
/// publisher: no successor is queued, no executor runs that generation
/// again, and no exit or exec path names it. Its `HvpatchLoopResult` is
/// never filled and `wait_process_jobs` waits for the life of the process.
/// That is the `go_types` wedge: the guest printed PASS, eighteen
/// executors parked in `take_row`, and main sat in
/// `HvpatchLoopResult::wait`.
///
/// The reap is driven from the test thread while the worker is held inside
/// its first quantum, so the settlement that follows is deterministic
/// rather than load-dependent.
#[test]
fn a_reaped_yield_publishes_the_process_job_it_would_have_stranded() {
    let (kernel, context) = bootstrap(14_610);
    let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(&kernel)));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(170, [Step::Yield, Step::Exit]);
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    *binding.entered.lock() = Some(Arc::clone(&entered));
    *binding.resume.lock() = Some(Arc::clone(&resume));
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    binding.notify_on_terminal_settlement(terminal_tx);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 170);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    // Publish THROUGH the factory so it holds the authority: the reaped
    // rejection this test needs comes from the factory's own rollover, and
    // an authority it never saw would make the transition a silent `Ok`.
    let authority = scheduler
        .admit_root(context.thread().key(), generation)
        .expect("admit root");
    TaskBindingResolver::<FakeBinding>::publish_test_root(
        &*factory,
        &scheduler,
        Arc::clone(context.thread()),
        authority,
    )
    .expect("publish the root through the factory");

    // The worker is inside its first quantum with the row claimed. Reap
    // the task here: the yield settlement that follows names a target the
    // kernel graph holds only as a retirement.
    entered.wait();
    assert!(kernel.reap_task_record_for_test(context.thread().task_key().id));
    resume.wait();

    let published = terminal_rx.recv_timeout(std::time::Duration::from_secs(60));
    let _ = pool.shutdown();
    published.expect(
        "a settlement whose target was reaped must publish the process job it owns; \
         nothing else can",
    );
}

/// The two executor deaths seen on HVF before a run hung (#2420).
const HVF_EXECUTOR_DEATHS: [&str; 2] = [
    "hypervisor operation failed: native service custody mismatch at \
     crates/carrick-vmm-hvf/src/metadata_grant/native_service.rs:1489:34",
    "hypervisor operation failed: native owed return of MM",
];

/// A carrier whose only executor dies with `death` while running the root.
/// The root's sibling is never runnable, so the census keeps one live task,
/// as a worker parked in a futex wait does.
fn carrier_with_dying_executor(
    pid: i32,
    death: &'static str,
) -> (
    Arc<Kernel>,
    KernelContext,
    Arc<Scheduler>,
    ExecutorPool<FakeFactory, FakeFactory>,
) {
    let (kernel, root) = bootstrap(pid);
    let _parked = sibling(&kernel, &root, pid + 100);
    let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(&kernel)));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&root, FakeBinding::new(760, [Step::FailRunWith(death)]));
    let generation = publish(&root, 760);
    let pool = start_pool(Arc::clone(&scheduler), factory, 1);
    drop(enqueue_root(&scheduler, &root, generation));
    (kernel, root, scheduler, pool)
}

/// #2420: an executor worker's death ends the run. The dead worker's
/// sibling stays parked, so the graph census still calls the carrier live and
/// no liveness verdict fires; before the executor-death verdict the run's
/// supervised wait parked for the life of the process (go-hello and go-real
/// hung to the harness timeout after `executor worker died`). Both death texts
/// seen on HVF are injected through the real worker and the real wait.
#[test]
fn executor_worker_death_ends_the_supervised_run_wait() {
    for (offset, death) in (0..).zip(HVF_EXECUTOR_DEATHS) {
        let (kernel, _root, scheduler, pool) = carrier_with_dying_executor(14_760 + offset, death);

        // The run's container job: nothing the dead worker owned will ever
        // publish it.
        let job = crate::vcpu_loop::HvpatchLoopResult::pending();
        let liveness = crate::vcpu_loop::outcome::ProcessGraphLiveness {
            kernel: Some(Arc::downgrade(&kernel)),
            scheduler: Some(Arc::clone(&scheduler)),
            recorded: Arc::default(),
            fixed_census: None,
            poll: Duration::from_millis(10),
            confirm: crate::vcpu_loop::outcome::LIVENESS_CONFIRM,
        };
        let (ended_tx, ended_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = ended_tx.send(job.wait_supervised(&liveness));
        });
        // Bounded by the harness, never by the product: a red run fails here
        // instead of hanging the suite.
        let ended = ended_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("an executor death must end the run's wait, not park it");
        let error = ended.expect_err("a dead executor's run ends with an error");
        let text = error.to_string();
        assert!(
            matches!(
                error,
                carrick_kernel::run_result::RuntimeError::KernelAborted { .. }
            ),
            "the death is a carrier-terminal abort: {text}"
        );
        assert!(
            text.contains("executor worker died index=0") && text.contains(death),
            "the run's error names the worker and its exact death: {text}"
        );
        let death_verdict = scheduler.executor_death().expect("scheduler verdict");
        assert_eq!(death_verdict.worker, 0);
        assert!(death_verdict.error.contains(death));

        let shutdown = pool
            .shutdown()
            .expect_err("the worker failure stays visible at shutdown");
        assert!(shutdown.to_string().contains(death));
    }
}

#[test]
fn failed_worker_releases_its_loaded_binding_before_pool_shutdown() {
    for (offset, step) in [Step::FailRun, Step::PanicRun].into_iter().enumerate() {
        let (kernel, context) = bootstrap(14_720 + offset as i32);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        let binding = FakeBinding::new(720, [step]);
        let (settled_tx, settled_rx) = std::sync::mpsc::channel();
        let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
        binding.notify_on_terminal_settlement(settled_tx);
        *binding.drop_notification.lock() = Some(dropped_tx);
        factory.install(&context, binding.clone());
        drop(binding);
        let generation = publish(&context, 720);
        let pool = start_pool(scheduler.clone(), factory.clone(), 1);
        drop(enqueue_root(&scheduler, &context, generation));
        settled_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("logical settlement");
        factory.bindings.lock().remove(&context.thread().key());
        let dropped = dropped_rx.recv_timeout(Duration::from_secs(1));
        assert_eq!(
            factory
                .events
                .lock()
                .iter()
                .filter(|event| event.kind == BackendEventKind::Destroy)
                .count(),
            0,
            "a failed worker must retain its vCPU until VM teardown"
        );
        let report = pool
            .shutdown()
            .expect_err("the original worker failure remains visible");
        assert!(report.to_string().contains(match step {
            Step::PanicRun => "panicked",
            _ => "injected",
        }));
        dropped.expect("a failed worker must release task custody before waiting for VM teardown");
    }
}

#[test]
fn terminal_settlement_retires_the_exact_binding_before_worker_destroy() {
    let (kernel, context) = bootstrap(14_013);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&context, FakeBinding::new(13, [Step::Exit]));
    let generation = publish(&context, 13);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);
    let report = pool.shutdown().expect("terminal settlement");
    assert_eq!(
        factory.retired_bindings.lock().as_slice(),
        &[(context.thread().key(), generation)]
    );
    let events = factory.events.lock();
    let destroy = events
        .iter()
        .position(|event| event.kind == BackendEventKind::Destroy)
        .expect("worker destroy");
    assert!(
        events[..destroy]
            .iter()
            .any(|event| event.kind == BackendEventKind::Save),
        "terminal binding retirement follows detach/save and precedes worker destroy"
    );
    assert_eq!(report.created(), report.destroyed());
}

#[test]
fn task_migrates_between_workers_only_after_complete_save_and_unbind() {
    let (kernel, context) = bootstrap(14_015);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    let binding = FakeBinding::new(15, [Step::Yield, Step::Exit]);
    *binding.entered.lock() = Some(Arc::clone(&entered));
    *binding.resume.lock() = Some(Arc::clone(&resume));
    factory.install(&context, binding);
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 15));
    // Worker A owns the live task. Its yield must settle before worker B
    // can claim it; affinity makes that handoff mandatory, not probabilistic.
    entered.wait();
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    resume.wait();
    drop(authority);
    pool.shutdown().expect("clean migration shutdown");
    let events = factory.events.lock();
    let task_events: Vec<_> = events
        .iter()
        .filter(|event| {
            event
                .task
                .is_some_and(|(key, _)| key == context.thread().key())
        })
        .collect();
    let loads: Vec<_> = task_events
        .iter()
        .enumerate()
        .filter(|(_, event)| event.kind == BackendEventKind::Load)
        .collect();
    assert!(
        loads
            .iter()
            .map(|(_, event)| event.executor)
            .collect::<BTreeSet<_>>()
            .len()
            > 1,
        "the real two-worker run must exercise migration"
    );
    assert_eq!(loads.len(), 2, "one controlled handoff");
    for window in loads.windows(2) {
        if window[0].1.executor == window[1].1.executor {
            continue;
        }
        assert!(
            task_events[window[0].0 + 1..window[1].0]
                .iter()
                .any(|event| event.kind == BackendEventKind::SaveComplete)
        );
        let previous_load = events
            .iter()
            .position(|event| std::ptr::eq(event, *window[0].1))
            .unwrap();
        let next_load = events
            .iter()
            .position(|event| std::ptr::eq(event, *window[1].1))
            .unwrap();
        let complete = events[previous_load + 1..next_load]
            .iter()
            .position(|event| event.kind == BackendEventKind::SaveComplete)
            .expect("complete save before migration");
        assert!(
            events[previous_load + 2 + complete..next_load]
                .iter()
                .any(|event| {
                    event.kind == BackendEventKind::Audit && event.executor == window[0].1.executor
                }),
            "source worker unbound and audited before migration"
        );
    }
    assert!(factory.concurrent_loads.lock().is_empty());
}

#[test]
fn self_affinity_syscall_migrates_before_the_next_guest_entry() {
    let (kernel, context) = bootstrap(14_019);
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(29, [Step::SetAffinity(GuestCpuId::new(1)), Step::Exit]);
    factory.install(&context, binding);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 29));
    drop(authority);
    pool.shutdown().expect("clean affinity migration shutdown");
    let events = factory.events.lock();
    let task_events: Vec<_> = events
        .iter()
        .filter(|event| {
            event
                .task
                .is_some_and(|(key, _)| key == context.thread().key())
        })
        .collect();
    let runs: Vec<_> = task_events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Run)
        .collect();
    assert_eq!(
        runs.len(),
        2,
        "one affinity syscall and one subsequent guest entry"
    );
    assert_ne!(
        runs[0].executor, runs[1].executor,
        "successful affinity change must migrate before guest re-entry"
    );
    assert_eq!(
        task_events
            .iter()
            .filter(|event| event.kind == BackendEventKind::Load)
            .count(),
        2,
        "exactly one migration, no retry or extra load"
    );
    assert_eq!(context.thread().last_cpu(), Some(GuestCpuId::new(1)));
    assert!(factory.concurrent_loads.lock().is_empty());
}

#[test]
fn remote_affinity_change_migrates_a_compute_task_without_a_tick_or_syscall() {
    let (kernel, caller) = bootstrap(14_021);
    caller
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let target = sibling(&kernel, &caller, 24_021);
    target
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let entered = Arc::new(Barrier::new(2));
    let binding = FakeBinding::new(31, [Step::ComputeUntilKick, Step::Exit]);
    *binding.entered.lock() = Some(Arc::clone(&entered));
    factory.install(&target, binding);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
    let authority = enqueue_root(&scheduler, &target, publish(&target, 31));
    entered.wait();
    assert_eq!(
        scheduler.queued_len(),
        0,
        "no fairness demand can cause this kick"
    );
    target
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    drop(authority);
    pool.shutdown()
        .expect("remote mask change kicks and migrates the compute task");
    let events = factory.events.lock();
    let runs: Vec<_> = events
        .iter()
        .filter(|event| {
            event.kind == BackendEventKind::Run
                && event
                    .task
                    .is_some_and(|(key, _)| key == target.thread().key())
        })
        .collect();
    assert_eq!(runs.len(), 2, "compute boundary then one migrated entry");
    assert_ne!(
        runs[0].executor, runs[1].executor,
        "excluded residency must migrate"
    );
    assert_eq!(target.thread().last_cpu(), Some(GuestCpuId::new(0)));
    assert_eq!(
        caller.thread().affinity().words()[0],
        1,
        "caller mask is unchanged"
    );
    assert!(factory.concurrent_loads.lock().is_empty());
}

#[test]
fn affinity_change_after_claim_migrates_before_the_first_guest_entry() {
    let (kernel, context) = bootstrap(14_022);
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(32, [Step::Exit]);
    *binding.affinity_on_load.lock() = Some(GuestCpuId::new(1));
    factory.install(&context, binding);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 32));
    drop(authority);
    pool.shutdown()
        .expect("claim/entry race settles and migrates once");
    let events = factory.events.lock();
    let runs: Vec<_> = events
        .iter()
        .filter(|event| {
            event.kind == BackendEventKind::Run
                && event
                    .task
                    .is_some_and(|(key, _)| key == context.thread().key())
        })
        .collect();
    let first_load = events
        .iter()
        .find(|event| event.kind == BackendEventKind::Load)
        .unwrap();
    assert_eq!(
        runs.len(),
        1,
        "an excluded claim must execute no guest instructions"
    );
    assert_ne!(
        runs[0].executor, first_load.executor,
        "load-time exclusion must migrate before entry"
    );
    assert_eq!(context.thread().last_cpu(), Some(GuestCpuId::new(1)));
    assert!(factory.concurrent_loads.lock().is_empty());
}

#[test]
fn resident_task_crosses_ten_thousand_syscalls_without_snapshot_or_tick() {
    let (kernel, context) = bootstrap(14_020);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(30, [Step::Syscalls(10_000), Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 30));
    drop(authority);
    pool.shutdown().expect("clean shutdown");
    assert_eq!(binding.progress.load(Ordering::SeqCst), 10_001);
    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        1,
        "only terminal save"
    );
    assert!(!scheduler.need_resched());
    assert_eq!(
        scheduler.snapshot_count(),
        0,
        "ordinary syscalls never settle"
    );
}

#[test]
fn queued_task_preempts_resident_syscall_loop_at_boundary() {
    let (kernel, first) = bootstrap(14_025);
    let second = sibling(&kernel, &first, 24_025);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());

    let (first_entered_tx, first_entered) = std::sync::mpsc::channel();
    let (first_resume, first_resume_rx) = std::sync::mpsc::channel();
    let first_binding = FakeBinding::new(31, [Step::Syscalls(10_000), Step::Exit]);
    *first_binding.run_notification.lock() = Some(first_entered_tx);
    *first_binding.run_release.lock() = Some(first_resume_rx);

    let (second_entered_tx, second_entered) = std::sync::mpsc::channel();
    let (second_resume, second_resume_rx) = std::sync::mpsc::channel();
    let second_binding = FakeBinding::new(32, [Step::Exit]);
    *second_binding.run_notification.lock() = Some(second_entered_tx);
    *second_binding.run_release.lock() = Some(second_resume_rx);

    factory.install(&first, Arc::clone(&first_binding));
    factory.install(&second, Arc::clone(&second_binding));

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_authority = enqueue_root(&scheduler, &first, publish(&first, 31));

    first_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("task A enters");
    let second_authority = enqueue_root(&scheduler, &second, publish(&second, 32));
    first_resume.send(()).unwrap();

    second_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("task B preempts A");
    // Keep B at its observed entry until the assertion is sampled. Otherwise
    // B can exit and A can finish before this test thread is scheduled again.
    let progress_when_b_entered = first_binding.progress.load(Ordering::SeqCst);
    assert!(
        progress_when_b_entered < 10_000,
        "task B must enter before task A exhausts its syscalls (progress: {progress_when_b_entered})"
    );

    second_resume.send(()).unwrap();
    drop((first_authority, second_authority));
    let report = pool.shutdown().expect("clean shutdown");
    assert_eq!(first_binding.progress.load(Ordering::SeqCst), 10_001);
    assert_eq!(second_binding.progress.load(Ordering::SeqCst), 1);
    assert_eq!(report.created(), 1);
    assert_eq!(report.destroyed(), 1);
}

/// An exit taken while EL1 is mid-operation (a stage-1 COW fault EL1 code
/// hit, resolved) is not a thread boundary: the slot's in-guest scheduler
/// state (its switched-in record) belongs to that operation, so the task is
/// resumed on its vCPU at once, never preempted and reloaded later (which
/// found the slot still holding the record: `EL1 zone slot 2 still held
/// threads when a task was loaded on it`, pidtaskdomain).
#[test]
fn queued_task_never_preempts_a_task_stopped_mid_el1() {
    let (kernel, first) = bootstrap(14_026);
    let second = sibling(&kernel, &first, 24_026);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());

    let first_entered = Arc::new(Barrier::new(2));
    let first_resume = Arc::new(Barrier::new(2));
    let first_binding = FakeBinding::new(33, [Step::ResumeEl1(10_000), Step::Exit]);
    *first_binding.entered.lock() = Some(Arc::clone(&first_entered));
    *first_binding.resume.lock() = Some(Arc::clone(&first_resume));

    let second_entered = Arc::new(Barrier::new(2));
    let second_binding = FakeBinding::new(34, [Step::Exit]);
    *second_binding.entered.lock() = Some(Arc::clone(&second_entered));

    factory.install(&first, Arc::clone(&first_binding));
    factory.install(&second, Arc::clone(&second_binding));

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_authority = enqueue_root(&scheduler, &first, publish(&first, 33));

    first_entered.wait();
    let second_authority = enqueue_root(&scheduler, &second, publish(&second, 34));
    first_resume.wait();

    second_entered.wait();
    assert_eq!(
        first_binding.progress.load(Ordering::SeqCst),
        10_001,
        "task B entered only after task A left EL1 (its exit)"
    );

    drop((first_authority, second_authority));
    pool.shutdown().expect("clean shutdown");
}

#[test]
fn demand_preemption_and_exact_signal_kick_advance_two_compute_tasks_without_stale_leak() {
    let (kernel, first) = bootstrap(14_030);
    let second = sibling(&kernel, &first, 24_030);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let first_gate = Arc::new(Barrier::new(2));
    let second_gate = Arc::new(Barrier::new(2));
    let second_resume = Arc::new(Barrier::new(2));
    let first_binding = FakeBinding::new(40, [Step::ComputeUntilKick, Step::Exit]);
    *first_binding.entered.lock() = Some(Arc::clone(&first_gate));
    let second_binding = FakeBinding::new(50, [Step::ComputeUntilKick, Step::Exit]);
    *second_binding.entered.lock() = Some(Arc::clone(&second_gate));
    *second_binding.resume.lock() = Some(Arc::clone(&second_resume));
    factory.install(&first, Arc::clone(&first_binding));
    factory.install(&second, Arc::clone(&second_binding));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_authority = enqueue_root(&scheduler, &first, publish(&first, 40));
    first_gate.wait();
    let second_authority = enqueue_root(&scheduler, &second, publish(&second, 50));
    // The enqueue demands the CPU: the running task is kicked. `need_resched`
    // is a transient the lone worker consumes as soon as it switches tasks,
    // so observe the delivered kick instead of sampling the flag.
    pool.wait_for_event(
        |event| {
            matches!(
                event,
                ExecutorPoolEvent::KickDelivered { thread, .. } if *thread == first.thread().key()
            )
        },
        Duration::from_secs(5),
    )
    .expect("enqueueing a second task kicks the running one");
    second_gate.wait();
    assert!(matches!(
        scheduler.wake(second.thread().key()),
        Ok(carrick_kernel::kernel::WakeDisposition::Kicked)
    ));
    second_resume.wait();
    drop((first_authority, second_authority));
    let report = pool.shutdown().expect("clean shutdown");
    assert!(first_binding.progress.load(Ordering::SeqCst) > 0);
    assert!(second_binding.progress.load(Ordering::SeqCst) > 0);
    for context in [&first, &second] {
        let saves = factory
            .events
            .lock()
            .iter()
            .filter(|event| {
                event.kind == BackendEventKind::Save
                    && event
                        .task
                        .is_some_and(|(key, _)| key == context.thread().key())
            })
            .count();
        assert_eq!(saves, 2, "one preemption plus terminal save");
    }
    let kick_threads: BTreeSet<_> = report
        .events()
        .iter()
        .filter_map(|event| match event.event {
            ExecutorPoolEvent::KickDelivered { thread, .. } => Some(thread),
            _ => None,
        })
        .collect();
    assert_eq!(
        kick_threads,
        BTreeSet::from([first.thread().key(), second.thread().key()])
    );
}

#[test]
fn rebind_in_delivery_validation_to_mutation_window_cannot_flag_or_receipt_successor() {
    let (kernel, context) = bootstrap(14_035);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let receipts = Arc::new(ReceiptLog::default());
    let kick = Arc::new(WorkerKick::new(Arc::clone(&receipts)));
    let registration = scheduler
        .register_executor(Arc::clone(&kick) as Arc<dyn carrick_kernel::kernel::ExecutorKick>)
        .expect("register exact worker kick");
    let authority = enqueue_root(&scheduler, &context, publish(&context, 55));
    drop(authority);
    let running = scheduler
        .take(&registration)
        .expect("claim first generation");
    let stale_generation = running.generation();
    let gate = Arc::new(Barrier::new(2));
    kick.install_delivery_validation_gate(Arc::clone(&gate));
    let receipt_gate = Arc::new(Barrier::new(2));
    kick.install_delivery_receipt_gate(Arc::clone(&receipt_gate));

    let wake_scheduler = Arc::clone(&scheduler);
    let thread_key = context.thread().key();
    let delivery = thread::spawn(move || wake_scheduler.wake(thread_key));
    gate.wait();

    let (successor_tx, successor_rx) = std::sync::mpsc::channel();
    let (settlement_probe_tx, settlement_probe_rx) = std::sync::mpsc::channel();
    let successor_attempt = Arc::new(Barrier::new(2));
    let successor_attempt_thread = Arc::clone(&successor_attempt);
    let settle_scheduler = Arc::clone(&scheduler);
    let settle_registration = registration.clone();
    let settle_receipts = Arc::clone(&receipts);
    let settle_kick = Arc::clone(&kick);
    let settlement = thread::spawn(move || {
        settlement_probe_tx
            .send(settle_kick.binding.try_lock().is_none())
            .expect("publish settlement-thread lock probe");
        successor_attempt_thread.wait();
        settle_scheduler
            .settle_runnable(running)
            .expect("unbind and publish successor");
        let successor = settle_scheduler
            .take(&settle_registration)
            .expect("bind exact successor generation");
        settle_receipts.record(
            successor.executor(),
            ExecutorPoolEvent::Loaded {
                thread: successor.thread_key(),
                generation: successor.generation(),
            },
        );
        let successor_generation = successor.generation();
        let successor_executor = successor.executor();
        let successor_thread = successor.thread_key();
        settle_scheduler
            .settle_exited(successor)
            .expect("settle exact successor generation");
        settle_receipts.record(
            successor_executor,
            ExecutorPoolEvent::SettledExited {
                thread: successor_thread,
                generation: successor_generation,
            },
        );
        successor_tx
            .send(successor_generation)
            .expect("publish exact successor generation");
    });
    assert!(
        settlement_probe_rx
            .recv()
            .expect("receive settlement-thread lock probe"),
        "the actual settlement thread must observe WouldBlock on the held validation lock"
    );
    gate.wait();
    receipt_gate.wait();
    let receipt_lock_held = kick.binding.try_lock().is_none();
    successor_attempt.wait();
    let early_successor = if receipt_lock_held {
        receipt_gate.wait();
        None
    } else {
        let successor = successor_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("old implementation permits successor before stale kick receipt");
        receipt_gate.wait();
        Some(successor)
    };
    let disposition = delivery.join().expect("join delayed delivery").unwrap();
    let successor_generation = early_successor.unwrap_or_else(|| {
        successor_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("successor claim after exact delivery mutation")
    });
    settlement.join().expect("join successor settlement");

    assert!(
        receipt_lock_held,
        "causal kick receipt must publish while the exact binding lock is retained"
    );
    assert_eq!(disposition, carrick_kernel::kernel::WakeDisposition::Kicked);
    assert_ne!(successor_generation, stale_generation);
    assert!(!kick.need_resched.load(Ordering::Acquire));
    let events = receipts.snapshot();
    let old_kick = events
        .iter()
        .position(|receipt| {
            matches!(
                receipt.event,
                ExecutorPoolEvent::KickDelivered { generation, .. }
                    if generation == stale_generation
            )
        })
        .expect("old exact kick receipt");
    let successor_loaded = events
        .iter()
        .position(|receipt| {
            matches!(
                receipt.event,
                ExecutorPoolEvent::Loaded { generation, .. }
                    if generation == successor_generation
            )
        })
        .expect("successor load receipt");
    let successor_settled = events
        .iter()
        .position(|receipt| {
            matches!(
                receipt.event,
                ExecutorPoolEvent::SettledExited { generation, .. }
                    if generation == successor_generation
            )
        })
        .expect("successor settlement receipt");
    assert!(old_kick < successor_loaded);
    assert!(old_kick < successor_settled);
}

#[test]
fn blocked_task_releases_the_only_worker_immediately() {
    let (kernel, blocked) = bootstrap(14_040);
    let runnable = sibling(&kernel, &blocked, 24_040);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&blocked, FakeBinding::new(60, [Step::Block]));
    factory.install(&runnable, FakeBinding::new(70, [Step::Exit]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let blocked_authority = enqueue_root(&scheduler, &blocked, publish(&blocked, 60));
    let runnable_authority = enqueue_root(&scheduler, &runnable, publish(&runnable, 70));
    drop((blocked_authority, runnable_authority));
    pool.shutdown().expect("clean shutdown");
    assert!(matches!(
        blocked.thread().execution_state(),
        ThreadExecutionState::Blocked { .. }
    ));
    assert!(matches!(
        runnable.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
}

#[test]
fn pool_drives_owned_blocked_continuation_into_kernel_state() {
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, ContinuationCapture, RestartClass,
    };

    let (kernel, blocked) = bootstrap(14_045);
    let runnable = sibling(&kernel, &blocked, 24_045);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let blocked_generation = publish(&blocked, 61);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnSleep {
            duration: Duration::from_secs(30),
            remaining: None,
        },
        ContinuationCapture::new(
            &blocked,
            blocked_generation,
            SyscallRequest::new(101, SyscallArgs([0; 6])),
            RestartClass::Never,
        )
        .expect("capture continuation"),
    )
    .expect("owned continuation");
    let continuation_id = continuation.id();
    let blocked_binding = FakeBinding::new(61, [Step::Block]);
    blocked_binding.block_with_continuation(continuation);
    factory.install(&blocked, blocked_binding);
    factory.install(&runnable, FakeBinding::new(71, [Step::Exit]));
    let runnable_generation = publish(&runnable, 71);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let blocked_authority = enqueue_root(&scheduler, &blocked, blocked_generation);
    let runnable_authority = enqueue_root(&scheduler, &runnable, runnable_generation);
    drop((blocked_authority, runnable_authority));
    pool.shutdown().expect("clean shutdown");

    assert!(matches!(
        blocked.thread().execution_state(),
        ThreadExecutionState::Blocked {
            continuation: Some(actual),
            ..
        } if actual == continuation_id
    ));
    assert!(
        scheduler
            .binding_for_thread(blocked.thread().key())
            .is_none()
    );
    assert!(matches!(
        runnable.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
}

#[test]
fn load_save_run_panic_audit_and_invalid_state_fail_exact_task_and_retire_worker() {
    for (case, step) in [
        ("run", Step::FailRun),
        ("panic", Step::PanicRun),
        ("invalid", Step::Invalid),
    ] {
        let (kernel, context) = bootstrap(14_100 + i32::try_from(case.len()).unwrap());
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        let binding = FakeBinding::new(80, [step]);
        factory.install(&context, binding);
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, publish(&context, 80));
        drop(authority);
        let report = pool.shutdown().expect_err("worker failure must surface");
        assert_eq!(report.retired_workers(), 1, "{case}");
        assert_eq!(report.report().created(), 1, "{case}");
        assert_eq!(report.report().destroyed(), 1, "{case}");
        let events = factory.events.lock();
        let create = events
            .iter()
            .find(|event| event.kind == BackendEventKind::Create)
            .expect("failed phase still creates one owner backend");
        let destroy = events
            .iter()
            .find(|event| event.kind == BackendEventKind::Destroy)
            .expect("failed phase destroys the owner backend");
        assert_eq!(create.host_thread, destroy.host_thread, "{case}");
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
    }

    for (case, inject) in [("load", 0_u8), ("save", 1_u8), ("audit", 2_u8)] {
        let (kernel, context) = bootstrap(14_200 + i32::from(inject));
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        let binding = FakeBinding::new(90, [Step::Yield]);
        binding.load_fails.store(inject == 0, Ordering::SeqCst);
        binding.save_fails.store(inject == 1, Ordering::SeqCst);
        binding.audit_fails.store(inject == 2, Ordering::SeqCst);
        factory.install(&context, binding);
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, publish(&context, 90));
        drop(authority);
        let report = pool.shutdown().expect_err("worker failure must surface");
        assert_eq!(report.retired_workers(), 1, "{case}");
        assert_eq!(report.report().created(), 1, "{case}");
        assert_eq!(report.report().destroyed(), 1, "{case}");
        let events = factory.events.lock();
        let create = events
            .iter()
            .find(|event| event.kind == BackendEventKind::Create)
            .expect("failed phase still creates one owner backend");
        let destroy = events
            .iter()
            .find(|event| event.kind == BackendEventKind::Destroy)
            .expect("failed phase destroys the owner backend");
        assert_eq!(create.host_thread, destroy.host_thread, "{case}");
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
    }
}

#[test]
fn controller_close_failing_audit_worker_retires_across_census_race() {
    let (kernel, context) = bootstrap(14_290);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(90, [Step::Yield]);
    binding.audit_fails.store(true, Ordering::SeqCst);
    factory.install(&context, binding);

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);

    // Wait until the worker has parked:
    let deadline = Instant::now() + Duration::from_secs(5);
    while scheduler.waiter_count() != 1 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for executor to park"
        );
        thread::yield_now();
    }

    let (census_arrived_tx, census_arrived_rx) = std::sync::mpsc::channel();
    let (census_resume_tx, census_resume_rx) = std::sync::mpsc::channel();
    let (unpark_tx, unpark_rx) = std::sync::mpsc::channel();
    scheduler.install_close_census_gate(census_arrived_tx, census_resume_rx);
    scheduler.install_post_unpark_epoch_gate(unpark_tx);

    let authority = scheduler
        .admit_root(context.thread().key(), publish(&context, 90))
        .unwrap();

    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
    let shutdown_thread = thread::spawn(move || {
        shutdown_tx
            .send(pool.shutdown())
            .expect("send shutdown result");
    });

    census_arrived_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("close reached census");

    // Wake the parked executor during census pause:
    authority
        .publish(&scheduler, Arc::clone(context.thread()))
        .unwrap();

    // Wait for the worker to unpark and read the epoch:
    unpark_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker unparked and read epoch");

    // Release close census:
    census_resume_tx.send(()).unwrap();

    // Release authority so active_authorities reaches 0 and queue can drain:
    drop(authority);

    let report = shutdown_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("shutdown must return without deadlock")
        .expect_err("worker audit failure must surface");

    shutdown_thread.join().expect("shutdown thread join");

    assert_eq!(report.retired_workers(), 1);
    assert_eq!(report.report().created(), 1);
    assert_eq!(report.report().destroyed(), 1);
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));

    let summary = scheduler.scheduler_summary();
    assert_eq!(summary.lifecycle, "closed");
    assert_eq!(scheduler.closed_waiter_observations(), 1);
}

#[test]
fn last_worker_failure_fails_queued_exact_generation_and_shutdown_returns() {
    let (kernel, first) = bootstrap(14_240);
    let second = sibling(&kernel, &first, 24_240);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let run_gate = Arc::new(Barrier::new(2));
    let first_binding = FakeBinding::new(91, [Step::FailRun]);
    *first_binding.entered.lock() = Some(Arc::clone(&run_gate));
    factory.install(&first, first_binding);
    factory.install(&second, FakeBinding::new(92, [Step::Exit]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_generation = publish(&first, 91);
    let second_generation = publish(&second, 92);
    let first_authority = enqueue_root(&scheduler, &first, first_generation);
    let second_authority = enqueue_root(&scheduler, &second, second_generation);
    run_gate.wait();
    drop((first_authority, second_authority));

    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
    let shutdown = thread::spawn(move || {
        shutdown_tx
            .send(pool.shutdown())
            .expect("publish shutdown result");
    });
    let result = shutdown_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("last-worker failure must not strand queued generations");
    let error = result.expect_err("backend failure remains reported");
    shutdown.join().expect("join shutdown observer");

    assert!(matches!(
        first.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(matches!(
        second.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert_eq!(error.report().created(), 1);
    assert_eq!(error.report().destroyed(), 1);
    assert_eq!(error.report().joined(), 1);
    let mut retired = factory.retired_bindings.lock().clone();
    retired.sort();
    let mut expected = vec![
        (first.thread().key(), first_generation),
        (second.thread().key(), second_generation),
    ];
    expected.sort();
    assert_eq!(
        retired, expected,
        "queued terminal drain retires both exact rows"
    );
}

#[test]
fn malicious_backend_retained_binding_cannot_receive_authority_or_hold_terminal_drain_open() {
    let (kernel, first) = bootstrap(14_242);
    let second = sibling(&kernel, &first, 24_242);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(MaliciousFactory::default());
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    factory.install(&first, Arc::clone(&entered), Arc::clone(&resume));
    factory.install(
        &second,
        Arc::new(Barrier::new(1)),
        Arc::new(Barrier::new(1)),
    );
    let first_generation = publish(&first, 92);
    let second_generation = publish(&second, 93);
    let pool = ExecutorPool::start(
        config(1),
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        factory,
        ExecutorBoundaryAudit::production(),
    )
    .expect("start malicious-binding pool");
    pool.submit_root(Arc::clone(first.thread()), first_generation)
        .expect("pool owns first root authority");
    entered.wait();
    pool.submit_root(Arc::clone(second.thread()), second_generation)
        .expect("pool owns queued second-root authority before failure");
    resume.wait();

    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
    let shutdown = thread::spawn(move || {
        shutdown_tx
            .send(pool.shutdown())
            .expect("publish retained-authority shutdown result");
    });
    let result = shutdown_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("failure cleanup must revoke its exact authority before terminal drain");
    let error = result.expect_err("backend failure remains reported");
    shutdown.join().expect("join retained-authority shutdown");

    assert!(matches!(
        first.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(matches!(
        second.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert_eq!(error.report().created(), 1);
    assert_eq!(error.report().destroyed(), 1);
    assert_eq!(error.report().joined(), 1);
}

#[test]
fn run_error_and_panic_charge_exact_cpu_receipt_once_before_failure() {
    for (offset, step) in [Step::FailRun, Step::PanicRun].into_iter().enumerate() {
        let (kernel, context) = bootstrap(14_245 + i32::try_from(offset).unwrap());
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        factory.install(&context, FakeBinding::new(93, [step]));
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, publish(&context, 93));
        drop(authority);
        pool.shutdown()
            .expect_err("failed run must retire and report worker");

        assert_eq!(context.thread().cpu_us(), 7);
        assert_eq!(context.thread().system_cpu_us(), 3);
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
    }
}

#[test]
fn missing_scoped_lease_return_fails_and_retires_exact_claim() {
    let (kernel, context) = bootstrap(14_247);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&context, FakeBinding::new(95, [Step::LoseLease]));
    let generation = publish(&context, 95);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);

    pool.shutdown()
        .expect_err("missing scoped lease return must retire worker");
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert_eq!(
        factory.retired_bindings.lock().as_slice(),
        &[(context.thread().key(), generation)]
    );
}

#[test]
fn missing_exact_hardware_identity_fails_pool_start_before_any_task_claim() {
    let (kernel, context) = bootstrap(14_248);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.fail_hardware_kick.store(true, Ordering::SeqCst);
    factory.install(&context, FakeBinding::new(96, [Step::Exit]));
    publish(&context, 96);
    let error = ExecutorPool::start(
        config(1),
        scheduler,
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    );
    assert!(
        error.is_err(),
        "missing hardware must fail before pool publication"
    );
    let events = factory.events.lock();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == BackendEventKind::Create)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == BackendEventKind::Destroy)
            .count(),
        1
    );
    assert!(
        events.iter().all(|event| event.task.is_none()),
        "startup failure must never claim or load a task"
    );
}

#[test]
fn mismatched_hardware_identity_fails_exact_loaded_claim() {
    let (kernel, context) = bootstrap(14_250);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.drift_hardware_on_load.store(true, Ordering::SeqCst);
    factory.install(&context, FakeBinding::new(98, [Step::Exit]));
    let generation = publish(&context, 98);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);

    pool.shutdown()
        .expect_err("changed vCPU identity must retire the loaded worker");
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert_eq!(
        factory.retired_bindings.lock().as_slice(),
        &[(context.thread().key(), generation)]
    );
}

#[test]
fn invalid_migration_authority_and_invalidation_failure_never_load_or_run_backend() {
    fn reject_case(
        pid: i32,
        continuation: Option<Aarch64SyscallContinuationV1>,
        configure: impl FnOnce(&Arc<Kernel>, &KernelContext, &Arc<FakeBinding>, &Arc<FakeFactory>),
    ) {
        let (kernel, context) = bootstrap(pid);
        let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(&kernel)));
        let factory = Arc::new(FakeFactory::default());
        let binding = FakeBinding::new(94, [Step::Exit]);
        factory.install(&context, Arc::clone(&binding));
        configure(&kernel, &context, &binding, &factory);
        let generation = context
            .thread()
            .publish_initial_task_state(task_state_with_continuation(&context, 94, continuation))
            .expect("publish migration test state");
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, generation);
        drop(authority);
        let error = pool
            .shutdown()
            .expect_err("invalid migration authority must retire worker");

        assert_eq!(error.retired_workers(), 1);
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
        assert!(!factory.events.lock().iter().any(|event| {
            matches!(
                event.kind,
                BackendEventKind::Invalidate | BackendEventKind::Load | BackendEventKind::Run
            )
        }));
        assert!(factory.inherited_state.lock().is_empty());
        assert!(factory.concurrent_loads.lock().is_empty());
    }

    reject_case(14_247, None, |_kernel, _context, binding, _factory| {
        binding.override_expected_abi(carrick_abi::LinuxGuestAbi::X86_64);
    });
    reject_case(14_248, None, |_kernel, _context, binding, _factory| {
        binding.override_expected_version(2);
    });
    reject_case(14_249, None, |kernel, context, binding, _factory| {
        let other = process_child(kernel, context, 24_249, "stale-mm");
        binding.override_expected_mm(other.shared().mm().id());
    });
    reject_case(14_250, None, |_kernel, _context, binding, _factory| {
        binding.override_expected_asid_generation(u64::MAX - 1);
    });
    reject_case(14_251, None, |_kernel, _context, binding, _factory| {
        binding.require_continuation_sequence(7);
    });
    reject_case(
        14_252,
        Some(Aarch64SyscallContinuationV1 {
            sequence: 0,
            state: 0,
            trap_kind: 0,
            response_action: 0,
            flags: 0,
            native_nr: 0,
            args: [0; 6],
            x8: 0,
            resume_pc: 0,
            spsr: 0,
            fp: 0,
            lr: 0,
            sp: 0,
            esr: 0,
            return_value: 0,
            resume_x16: 0,
            resume_x17: 0,
        }),
        |_kernel, _context, binding, _factory| {
            binding.require_continuation_sequence(7);
        },
    );
}

#[test]
fn ordinary_task_load_never_performs_an_asid_invalidation() {
    let (kernel, context) = bootstrap(14_255);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&context, FakeBinding::new(97, [Step::Exit]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 97));
    drop(authority);

    pool.shutdown().expect("pool shutdown");

    assert!(
        !factory
            .events
            .lock()
            .iter()
            .any(|event| event.kind == BackendEventKind::Invalidate)
    );
}

#[test]
fn destroy_error_and_panic_are_terminal_and_reported_after_join() {
    for destroy_mode in [1, 2] {
        let (kernel, context) = bootstrap(14_250 + destroy_mode as i32);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        factory.destroy_mode.store(destroy_mode, Ordering::SeqCst);
        factory.install(&context, FakeBinding::new(95, [Step::Exit]));
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, publish(&context, 95));
        drop(authority);
        let error = pool
            .shutdown()
            .expect_err("destroy failure must be reported");
        assert_eq!(error.retired_workers(), 1);
        assert_eq!(error.report().created(), 1);
        assert_eq!(error.report().destroyed(), 0);
        assert_eq!(error.report().joined(), 1);
    }
}

#[test]
fn authority_rolls_across_yield_and_preempt_before_normal_descendant_publication() {
    let (kernel, root) = bootstrap(14_290);
    let child = process_child(&kernel, &root, 24_290, "child");
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let root_binding = FakeBinding::new(98, [Step::Yield, Step::Preempt, Step::Yield, Step::Exit]);
    let child_binding = FakeBinding::new(99, [Step::Exit]);
    factory.install(&root, Arc::clone(&root_binding));
    factory.install(&child, child_binding);
    let root_generation = publish(&root, 98);
    let child_generation = publish(&child, 99);
    let (published_tx, published_rx) = std::sync::mpsc::channel();
    *root_binding.descendant.lock() = Some(DescendantPublication {
        child_thread: Arc::clone(child.thread()),
        child_generation,
        after_progress: 4,
        published: Some(published_tx),
    });
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    pool.submit_root(Arc::clone(root.thread()), root_generation)
        .expect("pool-owned root publication");
    published_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("descendant publication after three authority rollovers");
    let report = pool.shutdown().expect("normal descendant drain");

    assert!(matches!(
        root.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    assert!(matches!(
        child.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    assert_eq!(report.created(), 1);
    assert_eq!(report.destroyed(), 1);
    assert_eq!(report.joined(), 1);
}

#[test]
fn shutdown_drains_recursive_child_and_grandchild_before_destroy_and_join() {
    let (kernel, root) = bootstrap(14_300);
    let child = process_child(&kernel, &root, 24_300, "child");
    let grandchild = process_child(&kernel, &child, 34_300, "grandchild");
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let root_binding = FakeBinding::new(100, [Step::Yield, Step::Preempt, Step::Yield, Step::Exit]);
    let root_entered = Arc::new(Barrier::new(2));
    let root_resume = Arc::new(Barrier::new(2));
    *root_binding.entered.lock() = Some(Arc::clone(&root_entered));
    *root_binding.resume.lock() = Some(Arc::clone(&root_resume));
    let child_binding = FakeBinding::new(110, [Step::Yield, Step::Preempt, Step::Exit]);
    let grandchild_binding = FakeBinding::new(120, [Step::Exit]);
    factory.install(&root, Arc::clone(&root_binding));
    factory.install(&child, Arc::clone(&child_binding));
    factory.install(&grandchild, Arc::clone(&grandchild_binding));
    let root_generation = publish(&root, 100);
    let child_generation = publish(&child, 110);
    let grandchild_generation = publish(&grandchild, 120);
    *root_binding.descendant.lock() = Some(DescendantPublication {
        child_thread: Arc::clone(child.thread()),
        child_generation,
        after_progress: 4,
        published: None,
    });
    *child_binding.descendant.lock() = Some(DescendantPublication {
        child_thread: Arc::clone(grandchild.thread()),
        child_generation: grandchild_generation,
        after_progress: 3,
        published: None,
    });
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    pool.submit_root(Arc::clone(root.thread()), root_generation)
        .expect("pool retains root authority before publication");
    root_entered.wait();
    let close_started = Arc::new(Barrier::new(2));
    scheduler.install_close_started_gate(Arc::clone(&close_started));
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
    let shutdown = thread::spawn(move || {
        shutdown_tx
            .send(pool.shutdown())
            .expect("publish recursive shutdown result");
    });
    close_started.wait();
    root_resume.wait();
    let report = shutdown_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("recursive Closing drain result")
        .expect("recursive drain");
    shutdown.join().expect("join recursive shutdown");
    assert!(matches!(
        root.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    assert!(matches!(
        child.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    assert!(matches!(
        grandchild.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    assert_eq!(report.created(), report.destroyed());
    assert_eq!(report.destroyed(), report.joined());
    let events = report.events();
    let last_exit = events
        .iter()
        .rposition(|event| matches!(event.event, ExecutorPoolEvent::SettledExited { .. }))
        .unwrap();
    let destroy = events
        .iter()
        .position(|event| matches!(event.event, ExecutorPoolEvent::Destroyed))
        .unwrap();
    assert!(last_exit < destroy);
}

#[test]
fn alternating_tasks_never_inherit_cpu_mailbox_restart_or_tls_state() {
    let (kernel, first) = bootstrap(14_400);
    let second = sibling(&kernel, &first, 24_400);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&first, FakeBinding::new(130, [Step::Yield, Step::Exit]));
    factory.install(&second, FakeBinding::new(140, [Step::Yield, Step::Exit]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let first_authority = enqueue_root(&scheduler, &first, publish(&first, 130));
    let second_authority = enqueue_root(&scheduler, &second, publish(&second, 140));
    drop((first_authority, second_authority));
    pool.shutdown().expect("clean alternating shutdown");
    assert!(factory.inherited_state.lock().iter().all(
        |(_, credentials, restart, mailbox, tls)| {
            (*credentials, *restart, *mailbox, *tls) == (0, 0, 0, 0)
        }
    ));
    assert_eq!(first.thread().cpu_us(), 14);
    assert_eq!(first.thread().system_cpu_us(), 6);
    assert_eq!(second.thread().cpu_us(), 14);
    assert_eq!(second.thread().system_cpu_us(), 6);
}

#[test]
fn boundary_inventory_is_typed_exhaustive_and_receipts_are_totally_ordered() {
    let inventory = ExecutorBoundaryAudit::production().inventory();
    for required in [
        "vcpu-owner",
        "topology-depth",
        "hvf-fork-snapshot",
        "signal-progress",
        "active-kernel-context",
        "sysv-mq-fd-cache",
        "logical-mq-wait-state",
        "fanotify-internal-open-depth",
        "path-resolution-depth",
        "host-signal-mask",
        "exact-kick-binding",
        "task-cpu-accounting",
        "task-mailbox-continuation",
    ] {
        assert!(
            inventory.iter().any(|entry| entry.name == required),
            "{required}"
        );
    }
    assert!(
        inventory
            .iter()
            .all(|entry| entry.name != "sysv-mq-wait-cache" && entry.name != "sysv-mq-blocked-ids"),
        "SysV wait-word and blocked-id state belongs to the continuation, not executor TLS"
    );

    let (kernel, context) = bootstrap(14_500);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&context, FakeBinding::new(150, [Step::Exit]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let generation = publish(&context, 150);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);
    let report = pool.shutdown().expect("clean receipt shutdown");
    let sequences: Vec<_> = report.events().iter().map(|event| event.sequence).collect();
    assert!(sequences.windows(2).all(|window| window[0] < window[1]));
    for expected in [
        ExecutorPoolEvent::Created,
        ExecutorPoolEvent::AuditPassed,
        ExecutorPoolEvent::Claimed {
            thread: context.thread().key(),
            generation,
        },
        ExecutorPoolEvent::Loaded {
            thread: context.thread().key(),
            generation,
        },
        ExecutorPoolEvent::Saved {
            thread: context.thread().key(),
            generation,
        },
        ExecutorPoolEvent::Destroyed,
        ExecutorPoolEvent::Joined,
    ] {
        assert!(report.events().iter().any(|event| event.event == expected));
    }
}

#[test]
fn host_signal_mask_boundary_error_names_the_changed_signal() {
    struct RestoreSignalMask(libc::sigset_t);
    impl Drop for RestoreSignalMask {
        fn drop(&mut self) {
            let result =
                unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
            assert_eq!(result, 0);
        }
    }

    let boundary = WorkerBoundaryAudit::capture().expect("capture host signal mask baseline");
    let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    let mut previous = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    assert_eq!(unsafe { libc::sigemptyset(&mut blocked) }, 0);
    assert_eq!(unsafe { libc::sigaddset(&mut blocked, libc::SIGUSR1) }, 0);
    assert_eq!(
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) },
        0
    );
    let restore = RestoreSignalMask(previous);

    let error = boundary
        .audit_runtime_owned()
        .expect_err("changed host signal mask must fail closed")
        .to_string();
    assert_eq!(
        error,
        format!(
            "hypervisor operation failed: persistent executor boundary audit failed: host-signal-mask: added=[{}], removed=[]",
            libc::SIGUSR1
        )
    );
    drop(restore);
}

#[test]
fn real_owner_boundary_state_fails_or_resets_and_successor_observes_clean_state() {
    // Closed descriptor numbers can be reused by any other fixture in this
    // process before F_GETFD observes them. Own the descriptor namespace.
    if crate::carrier::tests::isolated_fixture_process(&[]) {
        return;
    }
    let (kernel, context) = bootstrap(14_550);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let receipts = Arc::new(ReceiptLog::default());
    let kick = Arc::new(WorkerKick::new(Arc::clone(&receipts)));
    let registration = scheduler
        .register_executor(Arc::clone(&kick) as Arc<dyn carrick_kernel::kernel::ExecutorKick>)
        .expect("register audit executor");
    let mut backend = BoundaryAuditProbe;
    let boundary = WorkerBoundaryAudit::capture().expect("capture host signal mask baseline");

    let topology = carrick_thread::fork_quiesce::TopologyDepth::acquire();
    assert!(boundary.audit_runtime(&mut backend).is_err());
    drop(topology);
    boundary
        .audit_runtime(&mut backend)
        .expect("topology unwound");

    SyscallDispatcher::with_dirty_executor_boundary_path_resolution_for_test(|| {
        assert!(boundary.audit_runtime(&mut backend).is_err());
    });
    boundary
        .audit_runtime(&mut backend)
        .expect("path depth unwound");

    carrick_kernel::dispatch::resources::with_dirty_captured_resources_for_executor_test(
        &context,
        || assert!(boundary.audit_runtime(&mut backend).is_err()),
    );
    boundary
        .audit_runtime(&mut backend)
        .expect("active/captured resources unwound");
    carrick_kernel::dispatch::resources::with_dirty_retiring_resources_for_executor_test(
        context.resources().files(),
        || assert!(boundary.audit_runtime(&mut backend).is_err()),
    );
    boundary
        .audit_runtime(&mut backend)
        .expect("retiring resources unwound");

    let fanotify = carrick_kernel::fanotify::InternalOpenGuard::enter();
    assert!(boundary.audit_runtime(&mut backend).is_err());
    drop(fanotify);
    boundary
        .audit_runtime(&mut backend)
        .expect("fanotify unwound");

    crate::vcpu_loop::signal::note_signal_progress();
    assert_ne!(crate::vcpu_loop::signal::signal_progress_count(), 0);
    boundary
        .audit_runtime(&mut backend)
        .expect("signal progress is resettable executor state");
    assert_eq!(crate::vcpu_loop::signal::signal_progress_count(), 0);

    struct RestoreSignalMask(libc::sigset_t);
    impl Drop for RestoreSignalMask {
        fn drop(&mut self) {
            let result =
                unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
            assert_eq!(result, 0);
        }
    }
    let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    let mut previous = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    assert_eq!(unsafe { libc::sigemptyset(&mut blocked) }, 0);
    assert_eq!(unsafe { libc::sigaddset(&mut blocked, libc::SIGUSR1) }, 0);
    assert_eq!(
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) },
        0
    );
    let restore = RestoreSignalMask(previous);
    assert!(boundary.audit_runtime(&mut backend).is_err());
    drop(restore);
    boundary
        .audit_runtime(&mut backend)
        .expect("host signal mask restored");

    let (cached_fd, wait_word_fd) =
        SyscallDispatcher::dirty_sysv_executor_boundary_state_for_test();
    boundary
        .audit_runtime(&mut backend)
        .expect("SysV host-fd cache is resettable executor state");
    assert_eq!(unsafe { libc::fcntl(cached_fd, libc::F_GETFD) }, -1);
    assert_eq!(unsafe { libc::fcntl(wait_word_fd, libc::F_GETFD) }, -1);
    assert!(SyscallDispatcher::sysv_executor_boundary_state_is_clear_for_test());
    boundary
        .audit_runtime(&mut backend)
        .expect("SysV reset leaves successor clean");

    let generation = publish(&context, 155);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);
    let running = scheduler
        .take(&registration)
        .expect("bind exact kick state");
    assert!(boundary.audit_clean(&mut backend, &kick).is_err());
    scheduler
        .settle_exited(running)
        .expect("clear exact kick binding");
    boundary
        .audit_clean(&mut backend, &kick)
        .expect("successor observes no kick identity");

    scheduler
        .unregister_executor(&registration)
        .expect("unregister audit executor");
}

#[test]
fn prohibited_real_owner_state_retires_worker_and_cleanup_leaves_no_inherited_state() {
    // This fixture also verifies closed descriptor numbers with F_GETFD.
    if crate::carrier::tests::isolated_fixture_process(&[]) {
        return;
    }
    for mode in [1, 3, 4, 5, 6] {
        let (kernel, context) = bootstrap(14_560 + mode as i32);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        factory.owner_dirty_mode.store(mode, Ordering::SeqCst);
        factory.install(&context, FakeBinding::new(156, [Step::Yield]));
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        let authority = enqueue_root(&scheduler, &context, publish(&context, 156));
        drop(authority);
        let error = pool
            .shutdown()
            .expect_err("dirty real owner state must retire worker");

        assert_eq!(error.retired_workers(), 1, "dirty owner mode {mode}");
        assert!(matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Failed { .. }
        ));
        assert_eq!(error.report().created(), 1);
        assert_eq!(error.report().destroyed(), 1);
        assert_eq!(error.report().joined(), 1);
        for (cached_fd, wait_word_fd) in factory.owner_dirty_fds.lock().iter().copied() {
            assert_eq!(unsafe { libc::fcntl(cached_fd, libc::F_GETFD) }, -1);
            assert_eq!(unsafe { libc::fcntl(wait_word_fd, libc::F_GETFD) }, -1);
        }
    }
}

#[test]
fn save_error_retains_exact_lease_authority_until_failure_settlement() {
    let (kernel, context) = bootstrap(14_600);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(160, [Step::Yield]);
    binding.save_fails.store(true, Ordering::SeqCst);
    factory.install(&context, binding);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 160));
    drop(authority);
    pool.shutdown().expect_err("save failure retires worker");
    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Failed {
            reason: ExecutionFailure::SnapshotSaveFailed,
            ..
        }
    ));
}

#[test]
fn pre_exit_executor_failure_publishes_an_error_instead_of_thread_done() {
    struct MissingTerminalResult {
        settlement: super::super::HvpatchExternalTerminalSettlement,
    }

    impl crate::vcpu_loop::continuation::PersistentQuantumJob for MissingTerminalResult {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut HvpatchQuantumControl<'_, '_>,
        ) -> ExecutorExit {
            unreachable!("executor failure settles this job without another poll")
        }

        fn after_terminal_settlement(&mut self) {
            self.settlement.publish_terminal(None);
        }
    }

    let (kernel, context) = bootstrap(14_601);
    let generation = publish(&context, 161);
    let scheduler = Scheduler::new(kernel);
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .expect("register failure-settlement executor");
    scheduler
        .make_runnable(context.thread().key())
        .expect("queue failure-settlement job");
    let running = scheduler.take(&executor).expect("claim failing job");

    let result = super::super::HvpatchLoopResult::pending();
    let completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let settlement =
        super::super::HvpatchExternalTerminalSettlement::new(result.clone(), completion.clone());
    let binding = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: context.shared().mm().id().raw(),
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(MissingTerminalResult {
                settlement: settlement.clone(),
            }),
            completion.clone(),
        )),
        Box::new(161_u64),
    ));
    let directory =
        TaskBindingDirectory::<crate::vcpu_loop::continuation::HvpatchTaskBinding>::default();
    directory
        .publish(context.thread().key(), generation, binding)
        .expect("publish exact failure-settlement binding");

    assert!(
        super::fail_running_and_retire::<crate::vcpu_loop::continuation::HvpatchTaskBinding, _>(
            &directory,
            &scheduler,
            running,
            ExecutionFailure::SnapshotRestoreFailed,
            &ReceiptLog::default(),
        )
        .is_none(),
        "exact failure settlement itself must succeed",
    );
    assert!(completion.is_finished());
    assert!(matches!(
        result.wait(),
        Err(carrick_kernel::run_result::RuntimeError::CarrierFailed(_))
    ));

    scheduler
        .unregister_executor(&executor)
        .expect("unregister failure-settlement executor");
    scheduler.close();
    scheduler.wait_closed();
}

/// The vfork child's clean `exit(0)`, which releases its parent.
pub(in crate::vcpu_loop) fn exit_vfork_child_cleanly(kernel: &Arc<Kernel>, child: &KernelContext) {
    kernel
        .exit_task(
            child.task().key().id,
            carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
            None,
        )
        .unwrap();
}

struct VforkTestFixture {
    kernel: Arc<Kernel>,
    parent: KernelContext,
    child: KernelContext,
    parent_generation: ExecutionGeneration,
    child_generation: ExecutionGeneration,
    wait: carrick_kernel::kernel::VforkParentWait,
    scheduler: Arc<Scheduler>,
    factory: Arc<FakeFactory>,
    parent_binding: Arc<FakeBinding>,
    parent_authority: Option<SubmissionAuthority>,
    directory: Arc<TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding>>,
    dormant:
        Option<super::PreparedTaskSubmission<crate::vcpu_loop::continuation::HvpatchTaskBinding>>,
    child_proof: TaskActivationProof,
    child_threads: crate::vcpu_loop::VcpuThreadRegistry,
    terminal_settlement: super::super::HvpatchExternalTerminalSettlement,
    runtime_directory: Arc<super::super::HvpatchRuntimeDirectory>,
    job_result: super::super::HvpatchLoopResult,
    job_completion: crate::vcpu_loop::continuation::LogicalJobCompletion,
}

impl VforkTestFixture {
    fn new(parent_tid: i32, child_tid: i32) -> Self {
        let (kernel, parent) = bootstrap(parent_tid);
        let plan = ClonePlan::from_flags(LinuxCloneFlags::VFORK | LinuxCloneFlags::VM).unwrap();
        let published = kernel
            .reserve_fork(&parent, plan, "vfork-fixture".to_owned(), None)
            .unwrap()
            .prepare_reference(ThreadId::synthetic_for_tests(child_tid))
            .unwrap()
            .commit()
            .unwrap();
        let child_ref = published.context().unwrap().retain_exact();
        let child_state = task_state(&child_ref, 20);
        let child_generation = child_ref
            .thread()
            .publish_initial_task_state(child_state.clone())
            .unwrap();
        let job_result = crate::vcpu_loop::HvpatchLoopResult::pending();
        let job_completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
        let hvpatch_child_binding = hvpatch_test_binding_with_completion(
            &child_ref,
            &child_state,
            20,
            job_completion.clone(),
        );

        let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
        let factory = Arc::new(FakeFactory::default());
        let parent_binding = FakeBinding::new(10, [Step::Block, Step::Exit]);
        let fake_child_binding = FakeBinding::new(20, [Step::Exit]);
        factory.install(&parent, Arc::clone(&parent_binding));
        factory.install(&child_ref, Arc::clone(&fake_child_binding));
        let parent_generation = publish(&parent, 10);
        let parent_authority = scheduler
            .admit_root(parent.thread().key(), parent_generation)
            .expect("admit root");

        let directory = Arc::new(TaskBindingDirectory::<
            crate::vcpu_loop::continuation::HvpatchTaskBinding,
        >::default());
        factory.install_directory(Arc::clone(&directory));
        let dormant = directory
            .prepare_submission(
                &scheduler,
                TaskSubmissionShape::Descendant {
                    grant: (parent.thread().key(), parent_generation),
                },
                Some(&parent_authority),
                Arc::clone(child_ref.thread()),
                child_generation,
                Arc::clone(&hvpatch_child_binding),
            )
            .unwrap();

        let (child_context, wait) = published.into_parts().unwrap();
        let wait = wait.unwrap();
        let child = child_context;
        let start_gate = child
            .thread()
            .take_opened_start_gate(child_generation)
            .unwrap();
        let child_proof = TaskActivationProof::validate(
            &child,
            &child_state,
            child_generation,
            hvpatch_child_binding.identity(),
            start_gate,
        )
        .unwrap();

        let child_threads = crate::vcpu_loop::VcpuThreadRegistry::new();
        let terminal_settlement = super::super::HvpatchExternalTerminalSettlement::new(
            job_result.clone(),
            job_completion.clone(),
        );
        let runtime_directory = Arc::new(super::super::HvpatchRuntimeDirectory::default());

        Self {
            kernel,
            parent,
            child,
            parent_generation,
            child_generation,
            wait,
            scheduler,
            factory,
            parent_binding,
            parent_authority: Some(parent_authority),
            directory,
            dormant: Some(dormant),
            child_proof,
            child_threads,
            terminal_settlement,
            runtime_directory,
            job_result,
            job_completion,
        }
    }

    fn make_activation(
        &mut self,
        proof: Option<TaskActivationProof>,
    ) -> super::PreparedVforkChildActivation {
        let member_pub = super::super::PersistentProcessMemberPublication::new(
            self.child_threads.clone(),
            &self.terminal_settlement,
        );
        let dormant = self.dormant.take().expect("dormant submission");
        let job_reservation = self
            .runtime_directory
            .container_job_group(self.child.container().id())
            .reserve()
            .expect("reserve vfork child job");
        super::PreparedVforkChildActivation::new(
            dormant,
            Arc::clone(&self.scheduler),
            Arc::clone(self.child.thread()),
            proof.unwrap_or(self.child_proof),
            member_pub,
            job_reservation,
            self.job_result.clone(),
            self.job_completion.clone(),
            {
                let retirement = super::super::ProcessPhysicalRetirement::default();
                retirement
                    .publish(vec![self.job_completion.clone()])
                    .expect("publish fixture process retirement");
                retirement
            },
        )
    }

    fn make_continuation(&self) -> carrick_kernel::kernel::continuation::BlockedContinuation {
        let parent_capture = carrick_kernel::kernel::continuation::ContinuationCapture::new(
            &self.parent,
            self.parent_generation,
            SyscallRequest::new(220, SyscallArgs([0; 6])),
            carrick_kernel::kernel::continuation::RestartClass::Never,
        )
        .unwrap();
        carrick_kernel::kernel::continuation::BlockedContinuation::from_vfork_parent(
            parent_capture,
            self.child.task().key(),
            self.wait.clone(),
        )
        .unwrap()
    }
}

#[test]
fn vfork_activation_hook_ignores_another_live_fixture() {
    // Deliberately reuse numeric identities: a TaskKey alone cannot separate
    // two independent Kernel fixtures.
    let mut owner = VforkTestFixture::new(14_506, 24_506);
    let mut other = VforkTestFixture::new(14_506, 24_506);
    assert_eq!(owner.child.task().key(), other.child.task().key());
    let observed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&observed);
    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(owner.child.task(), move || {
            flag.store(true, Ordering::SeqCst);
        });
    let activation = other.make_activation(None);
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        tx.send(activation.activate()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    worker.join().unwrap();
    assert!(
        !observed.load(Ordering::SeqCst),
        "another fixture fired the owner's hook"
    );
    owner.make_activation(None).activate().unwrap();
    assert!(observed.load(Ordering::SeqCst));
}

#[test]
fn vfork_activation_failpoint_ignores_another_live_fixture() {
    let mut owner = VforkTestFixture::new(14_507, 24_507);
    let mut other = VforkTestFixture::new(14_507, 24_507);
    let _failpoint = super::super::install_hvpatch_process_failpoint(
        owner.child.task(),
        super::super::HvpatchProcessFailpoint::Activation,
    );
    let activation = other.make_activation(None);
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        tx.send(activation.activate()).unwrap();
    });
    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    worker.join().unwrap();
    assert!(
        result.is_ok(),
        "another fixture consumed the owner's failpoint: {result:?}"
    );
    assert!(owner.make_activation(None).activate().is_err());
}

#[test]
fn vfork_hook_drop_uninstalls_only_its_own_fixture() {
    let mut owner = VforkTestFixture::new(14_508, 24_508);
    let mut other = VforkTestFixture::new(14_508, 24_508);
    let owner_observed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&owner_observed);
    let guard = super::PreparedVforkChildActivation::set_test_hook(owner.child.task(), move || {
        flag.store(true, Ordering::SeqCst);
    });
    let other_observed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&other_observed);
    let _other_guard =
        super::PreparedVforkChildActivation::set_test_hook(other.child.task(), move || {
            flag.store(true, Ordering::SeqCst);
        });
    drop(guard);
    owner.make_activation(None).activate().unwrap();
    assert!(!owner_observed.load(Ordering::SeqCst));
    assert!(!other_observed.load(Ordering::SeqCst));
    other.make_activation(None).activate().unwrap();
    assert!(other_observed.load(Ordering::SeqCst));
}

#[test]
fn dropped_vfork_activation_releases_unpublished_job_reservation() {
    let mut fixture = VforkTestFixture::new(14_500, 24_500);
    let activation = fixture.make_activation(None);
    assert_eq!(fixture.runtime_directory.live_job_group_count(), 1);
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);

    drop(activation);

    assert_eq!(fixture.runtime_directory.live_job_group_count(), 0);
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);
    assert!(fixture.child_threads.is_empty());
}

#[test]
fn vfork_deferred_child_activation_runs_after_parent_backend_saved() {
    let mut fixture = VforkTestFixture::new(14_501, 24_501);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);

    let parent_key = fixture.parent.thread().key();
    let factory_events = Arc::clone(&fixture.factory.events);
    let save_observed_at_activation = Arc::new(AtomicBool::new(false));
    let observed_flag = Arc::clone(&save_observed_at_activation);
    let kernel = Arc::clone(&fixture.kernel);
    let child = fixture.child.retain_exact();
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    fixture
        .parent_binding
        .notify_on_terminal_settlement(terminal_tx);

    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(fixture.child.task(), move || {
            let events = factory_events.lock().clone();
            let parent_saved = events.iter().any(|e| {
                e.kind == BackendEventKind::Save && e.task.is_some_and(|(k, _)| k == parent_key)
            });
            observed_flag.store(parent_saved, Ordering::SeqCst);
            exit_vfork_child_cleanly(&kernel, &child);
        });

    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    terminal_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("parent terminal settlement after vfork release");

    pool.shutdown().expect("clean pool shutdown");

    assert_eq!(fixture.runtime_directory.live_job_group_count(), 1);
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 1);
    if !fixture.job_result.is_ready() {
        fixture
            .job_result
            .publish(Ok(super::super::VcpuLoopOutcome::ThreadDone));
        fixture.job_completion.publish();
    }
    assert_eq!(
        fixture
            .runtime_directory
            .container_job_group(fixture.child.container().id())
            .join()
            .expect("join activated vfork child"),
        1
    );
    assert_eq!(fixture.runtime_directory.live_job_group_count(), 0);

    assert!(
        save_observed_at_activation.load(Ordering::SeqCst),
        "Parent backend must be saved before child activation runs"
    );
}

#[test]
fn vfork_continuation_enrollment_failure_releases_job_reservation() {
    let mut fixture = VforkTestFixture::new(14_505, 24_505);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);
    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    pool.control.wait_service.fail_next_enroll_for_test();
    let control = Arc::clone(&pool.control);
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    let _ = pool.shutdown();

    assert_eq!(control.wait_service.live_registration_count_for_test(), 0);

    assert_eq!(fixture.runtime_directory.live_job_group_count(), 0);
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);
    assert!(fixture.child_threads.is_empty());
}

/// #4026 review P0-3, on the production pool: the parent's registration is
/// cancelled inside the seat handoff window (the process is exiting). Its
/// enrolment finds the wait already terminal, so the prepared child
/// activation is dropped unrun: the child is never published, its job
/// reservation is released, and no registration stays live.
#[test]
fn vfork_registration_cancelled_during_handoff_drops_the_child_activation_unrun() {
    let mut fixture = VforkTestFixture::new(14_511, 24_511);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);
    let activated = Arc::new(AtomicUsize::new(0));
    let activated_in_hook = Arc::clone(&activated);
    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(fixture.child.task(), move || {
            activated_in_hook.fetch_add(1, Ordering::SeqCst);
        });
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    fixture
        .parent_binding
        .notify_on_terminal_settlement(terminal_tx);
    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);
    assert_eq!(
        fixture.runtime_directory.live_job_group_count(),
        1,
        "the prepared activation holds the child's job reservation"
    );

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    pool.control.wait_service.cancel_next_enroll_for_test(
        carrick_kernel::kernel::continuation::CancellationCause::ProcessExit,
    );
    let control = Arc::clone(&pool.control);
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    terminal_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("parent terminal settlement");
    let report = pool.shutdown().expect("clean shutdown");

    assert_eq!(
        activated.load(Ordering::SeqCst),
        0,
        "a cancelled enrolment must not activate the vfork child"
    );
    assert_eq!(control.wait_service.live_registration_count_for_test(), 0);
    assert_eq!(
        fixture.runtime_directory.live_job_group_count(),
        0,
        "the dropped activation released the child's job reservation"
    );
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);
    assert!(
        fixture.child_threads.is_empty(),
        "the child was never published"
    );
    assert_eq!(
        report.events().iter().filter(|receipt| matches!(
            receipt.event,
            ExecutorPoolEvent::SettledExited { thread, .. } if thread == fixture.parent.thread().key()
        )).count(),
        1,
        "the parent settles terminally exactly once"
    );
}

/// #4026 review P0-3, on the production pool: the vfork parent is reaped
/// while its worker is inside the quantum that parks it. The settlement
/// records no successor and enrols nothing, so the prepared child activation
/// is dropped unrun: no child publication, no stranded job reservation.
#[test]
fn vfork_parent_reaped_under_its_settlement_drops_the_child_activation_unrun() {
    let mut fixture = VforkTestFixture::new(14_512, 24_512);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);
    let activated = Arc::new(AtomicUsize::new(0));
    let activated_in_hook = Arc::clone(&activated);
    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(fixture.child.task(), move || {
            activated_in_hook.fetch_add(1, Ordering::SeqCst);
        });
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    *fixture.parent_binding.entered.lock() = Some(Arc::clone(&entered));
    *fixture.parent_binding.resume.lock() = Some(Arc::clone(&resume));
    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let control = Arc::clone(&pool.control);
    // Publish through the factory so it holds the authority: the reaped
    // rejection comes from the factory's own rollover.
    let parent_auth = fixture.parent_authority.take().unwrap();
    TaskBindingResolver::<FakeBinding>::publish_test_root(
        &*fixture.factory,
        &fixture.scheduler,
        Arc::clone(fixture.parent.thread()),
        parent_auth,
    )
    .expect("publish the parent through the factory");

    // The worker holds the parent inside its quantum. Reap it here, so the
    // parking settlement that follows names a reaped target.
    entered.wait();
    assert!(
        fixture
            .kernel
            .reap_task_record_for_test(fixture.parent.thread().task_key().id)
    );
    resume.wait();

    pool.shutdown().expect("clean shutdown after reap");

    assert_eq!(
        fixture
            .parent_binding
            .reaped_settlements
            .load(Ordering::SeqCst),
        1,
        "the parent's parking settlement met a reaped target"
    );
    assert_eq!(
        activated.load(Ordering::SeqCst),
        0,
        "a reaped parent must not activate its vfork child"
    );
    assert_eq!(control.wait_service.live_registration_count_for_test(), 0);
    assert_eq!(
        fixture.runtime_directory.live_job_group_count(),
        0,
        "the dropped activation released the child's job reservation"
    );
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);
    assert!(
        fixture.child_threads.is_empty(),
        "the child was never published"
    );
}

#[test]
fn vfork_child_activation_runs_only_after_parent_registration_enrols() {
    let mut fixture = VforkTestFixture::new(14_509, 24_509);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);
    let kernel = Arc::clone(&fixture.kernel);
    let child = fixture.child.retain_exact();
    let parent_thread = Arc::clone(fixture.parent.thread());
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    fixture
        .parent_binding
        .notify_on_terminal_settlement(terminal_tx);
    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let control = Arc::clone(&pool.control);
    let observed = Arc::new(parking_lot::Mutex::new(None));
    let observed_in_hook = Arc::clone(&observed);
    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(fixture.child.task(), move || {
            *observed_in_hook.lock() = Some((
                control.wait_service.enrolled_registration_count_for_test(),
                matches!(
                    parent_thread.execution_state(),
                    ThreadExecutionState::Blocked { .. }
                ),
            ));
            exit_vfork_child_cleanly(&kernel, &child);
        });
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    terminal_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("parent terminal settlement after vfork release");
    pool.shutdown().expect("clean pool shutdown");

    assert_eq!(
        *observed.lock(),
        Some((1, true)),
        "vfork child activated before the parked parent's registration enrolled"
    );
}

#[test]
fn vfork_child_activation_failure_after_enrol_fails_parent_once_and_retires_registration() {
    let mut fixture = VforkTestFixture::new(14_510, 24_510);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);
    let _failpoint = super::super::install_hvpatch_process_failpoint(
        fixture.child.task(),
        super::super::HvpatchProcessFailpoint::Activation,
    );
    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let control = Arc::clone(&pool.control);
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    let shutdown = pool.shutdown();
    assert!(
        shutdown.is_err(),
        "activation failure must publish the worker death: {shutdown:?}"
    );

    // Parked at parent+1, failed exactly once at parent+2.
    let failed_at = ExecutionGeneration::from_raw(fixture.parent_generation.raw() + 2);
    assert!(
        matches!(
            fixture.parent.thread().execution_state(),
            ThreadExecutionState::Failed {
                generation,
                reason: ExecutionFailure::SnapshotRestoreFailed,
            } if generation == failed_at
        ),
        "parent must be failed once, at its parked successor: {:?}",
        fixture.parent.thread().execution_state()
    );
    assert_eq!(control.wait_service.live_registration_count_for_test(), 0);
    assert!(matches!(
        fixture.child.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(fixture.child_threads.is_empty());
    assert_eq!(fixture.runtime_directory.live_job_group_count(), 0);
    assert_eq!(fixture.runtime_directory.live_process_job_count(), 0);
}

#[test]
fn vfork_release_during_child_activation_preserves_wake_edge_through_parent_settlement() {
    let mut fixture = VforkTestFixture::new(14_502, 24_502);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);

    let kernel = Arc::clone(&fixture.kernel);
    let child = fixture.child.retain_exact();
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    fixture
        .parent_binding
        .notify_on_terminal_settlement(terminal_tx);

    // Release vfork during activation (after dormant.activate succeeds, before parent blocked settlement)
    let _guard =
        super::PreparedVforkChildActivation::set_test_hook(fixture.child.task(), move || {
            exit_vfork_child_cleanly(&kernel, &child);
        });

    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    terminal_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("released vfork parent terminal settlement");

    let report = pool
        .shutdown()
        .expect("clean pool shutdown when release edge preserved");
    let _ = report;

    assert!(matches!(
        fixture.parent.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
}

#[test]
fn vfork_child_activation_failure_rolls_back_and_fails_parent_claim() {
    let mut fixture = VforkTestFixture::new(14_503, 24_503);
    let continuation = fixture.make_continuation();

    // Invalid proof with mismatched thread
    let invalid_proof = TaskActivationProof {
        thread: fixture.parent.thread().key(),
        generation: fixture.child_generation,
        identity: TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: fixture.child.shared().mm().id(),
            asid_generation: fixture.child.shared().mm().id().raw(),
        },
    };
    let activation = fixture.make_activation(Some(invalid_proof));

    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    let _ = pool.shutdown();

    // Child dormant submission rolled back (not present in directory)
    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            fixture.directory.as_ref(),
            fixture.child.thread().key(),
            fixture.child_generation,
        )
        .is_err()
    );
    // Child member publication rolled back
    assert!(fixture.child_threads.is_empty());
    assert!(matches!(
        fixture.child.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    // Parent is in exact Failed state, not stranded in Blocked
    assert!(matches!(
        fixture.parent.thread().execution_state(),
        ThreadExecutionState::Failed {
            reason: ExecutionFailure::SnapshotRestoreFailed,
            ..
        }
    ));
}

#[test]
fn vfork_child_activation_failpoint_rolls_back_and_fails_parent_claim() {
    let mut fixture = VforkTestFixture::new(14_504, 24_504);
    let continuation = fixture.make_continuation();
    let activation = fixture.make_activation(None);

    let _failpoint = super::super::install_hvpatch_process_failpoint(
        fixture.child.task(),
        super::super::HvpatchProcessFailpoint::Activation,
    );

    fixture
        .parent_binding
        .block_with_vfork_continuation(continuation, activation);

    let pool = start_pool(
        Arc::clone(&fixture.scheduler),
        Arc::clone(&fixture.factory),
        1,
    );
    let parent_auth = fixture.parent_authority.take().unwrap();
    parent_auth
        .publish(&fixture.scheduler, Arc::clone(fixture.parent.thread()))
        .unwrap();
    drop(parent_auth);

    let _ = pool.shutdown();

    assert!(
        <TaskBindingDirectory<crate::vcpu_loop::continuation::HvpatchTaskBinding> as TaskBindingResolver<_>>::resolve(
            fixture.directory.as_ref(),
            fixture.child.thread().key(),
            fixture.child_generation,
        )
        .is_err()
    );
    assert!(fixture.child_threads.is_empty());
    assert!(matches!(
        fixture.child.thread().execution_state(),
        ThreadExecutionState::Failed { .. }
    ));
    assert!(matches!(
        fixture.parent.thread().execution_state(),
        ThreadExecutionState::Failed {
            reason: ExecutionFailure::SnapshotRestoreFailed,
            ..
        }
    ));
}

struct TerminalRetirementTestCleanup {
    resume_tx: Option<std::sync::mpsc::Sender<()>>,
    pool: Option<ExecutorPool<FakeFactory, FakeFactory>>,
}

impl Drop for TerminalRetirementTestCleanup {
    fn drop(&mut self) {
        if let Some(resume) = self.resume_tx.take() {
            let _ = resume.send(());
        }
        if let Some(pool) = self.pool.take() {
            let _ = pool.shutdown();
        }
    }
}

#[test]
fn terminal_retirement_does_not_hold_topology_lock_across_detached_cleanup() {
    let (process, context) = crate::hvpatch::process_context_for_tests(14_990);
    let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(context.kernel())));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(99, [Step::Exit]);
    let (gate_tx, gate_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.retire_detached_address_space_gate.lock() = Some(gate_tx);
    *binding.retire_detached_address_space_resume.lock() = Some(resume_rx);
    let tid = ThreadId::from_guest_supplied_tid(context.thread().key().tid.raw());
    let pending = process
        .begin_address_space_retirement(0, tid, None)
        .expect("pending retirement");
    *binding.pending_address_space_retirement.lock() = Some(pending);
    factory.install(&context, Arc::clone(&binding));

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let mut cleanup = TerminalRetirementTestCleanup {
        resume_tx: Some(resume_tx),
        pool: Some(pool),
    };
    let generation = publish(&context, 99);
    let authority = enqueue_root(&scheduler, &context, generation);
    drop(authority);

    gate_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker must reach detached cleanup gate");

    // While detached terminal cleanup is running, the executor does NOT hold
    // the carrier frame registry lock. Concurrent attempts to lock the frame
    // registry must succeed.
    let try_lock = carrick_thread::fork_quiesce::frame_registry_lock().try_lock();
    assert!(
        try_lock.is_some(),
        "while detached terminal cleanup is running, frame_registry_lock must not be held"
    );
    drop(try_lock);

    // Release the worker and shut down the pool before asserting
    if let Some(resume) = cleanup.resume_tx.take() {
        let _ = resume.send(());
    }
    let pool = cleanup.pool.take().expect("pool");
    pool.wait_for_event(
        |event| matches!(event, ExecutorPoolEvent::SettledExited { .. }),
        Duration::from_secs(5),
    )
    .expect("worker settlement event observed");
    pool.shutdown().expect("pool shutdown");

    assert!(matches!(
        context.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
}

#[test]
fn test_lazy_vcpu_same_executor_reclaim_skips_snapshot_and_overlay() {
    let (kernel, context) = bootstrap(15_001);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(201, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, publish(&context, 201));

    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 1);

    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        0,
        "lazy save on block boundary must not snapshot vCPU registers"
    );

    factory.overlay_count.store(0, Ordering::SeqCst);

    scheduler
        .wake(context.thread().key())
        .expect("wake blocked resident task");

    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 2);

    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        0,
        "re-claim by same executor without intervening load must take 0 snapshots"
    );
    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        0,
        "re-claim by same executor without intervening load must perform 0 overlays"
    );

    drop(authority);
    pool.shutdown().expect("clean pool shutdown");
}

#[test]
fn test_lazy_vcpu_intervening_load_materializes_resident_task() {
    let (kernel, first) = bootstrap(15_002);
    let second = sibling(&kernel, &first, 25_002);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());

    let first_binding = FakeBinding::new(202, [Step::Block, Step::Exit]);
    let second_binding = FakeBinding::new(203, [Step::Block, Step::Exit]);
    factory.install(&first, Arc::clone(&first_binding));
    factory.install(&second, Arc::clone(&second_binding));

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);

    let first_auth = enqueue_root(&scheduler, &first, publish(&first, 202));
    let deadline = Instant::now() + Duration::from_secs(5);
    while first_binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(first_binding.progress.load(Ordering::SeqCst), 1);
    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        0,
        "first task parked without snapshot"
    );

    let second_auth = enqueue_root(&scheduler, &second, publish(&second, 203));
    let deadline = Instant::now() + Duration::from_secs(5);
    while second_binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(second_binding.progress.load(Ordering::SeqCst), 1);

    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        1,
        "intervening load of task B must force exactly ONE snapshot of parked task A"
    );

    factory.overlay_count.store(0, Ordering::SeqCst);

    scheduler.wake(first.thread().key()).expect("wake task A");
    let deadline = Instant::now() + Duration::from_secs(5);
    while first_binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(first_binding.progress.load(Ordering::SeqCst), 2);

    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        1,
        "returning task A must perform exactly ONE overlay"
    );

    scheduler.wake(second.thread().key()).expect("wake task B");
    let deadline = Instant::now() + Duration::from_secs(5);
    while second_binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    drop((first_auth, second_auth));
    pool.shutdown().expect("clean pool shutdown");
}

#[test]
fn test_lazy_vcpu_typed_accessor_forces_materialization() {
    let (kernel, context) = bootstrap(15_003);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(204, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 204);
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let registration = scheduler.register_executor(worker).unwrap();
    let mut executor = factory.create(&registration).unwrap();
    let authority = enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler.take(&registration).unwrap();
    let lease = running.take_lease();

    let task = RunnableTask {
        thread: context.thread().key(),
        generation,
        lease: &lease,
        binding: Arc::clone(&binding),
    };
    executor.load(&task).unwrap();
    let need_resched = AtomicBool::new(false);
    let publish_test_descendant =
        |_c: Arc<carrick_kernel::kernel::Thread>, _g: ExecutionGeneration| Ok(());
    let mut submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &publish_test_descendant,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
        exec_replacement: None,
    };
    let exit = executor
        .run_until_boundary(&need_resched, &mut submission)
        .unwrap();
    assert!(matches!(exit, ExecutorExit::Blocked(_)));
    let lease = submission.take_execution_lease().unwrap();
    let _saved = executor.save(lease).unwrap();

    assert_eq!(factory.snapshot_count.load(Ordering::SeqCst), 0);
    let mut residency = binding.cpu_residency().expect("residency recorded");
    assert!(matches!(
        residency,
        super::residency::TaskCpuResidency::Resident { .. }
    ));

    let materialized_cpu = residency
        .materialize_with(|_exec, res_gen| executor.snapshot_resident_task(res_gen))
        .expect("materialize via typed accessor")
        .clone();

    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        1,
        "typed accessor on Resident task must force exactly ONE snapshot"
    );
    assert!(matches!(
        residency,
        super::residency::TaskCpuResidency::Materialized(_)
    ));

    let second_call_cpu = residency
        .materialize_with(|_exec, res_gen| executor.snapshot_resident_task(res_gen))
        .expect("materialize idempotent")
        .clone();
    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        1,
        "subsequent calls on materialized state must not snapshot again"
    );
    assert_eq!(materialized_cpu, second_call_cpu);

    drop(authority);
}

#[test]
fn test_lazy_vcpu_executor_destroy_materializes_resident_task() {
    let (kernel, context) = bootstrap(15_004);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(205, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 205);
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let registration = scheduler.register_executor(worker).unwrap();
    let mut executor = factory.create(&registration).unwrap();
    let authority = enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler.take(&registration).unwrap();
    let lease = running.take_lease();

    let task = RunnableTask {
        thread: context.thread().key(),
        generation,
        lease: &lease,
        binding: Arc::clone(&binding),
    };
    executor.load(&task).unwrap();
    let need_resched = AtomicBool::new(false);
    let publish_test_descendant =
        |_c: Arc<carrick_kernel::kernel::Thread>, _g: ExecutionGeneration| Ok(());
    let mut submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &publish_test_descendant,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
        exec_replacement: None,
    };
    let exit = executor
        .run_until_boundary(&need_resched, &mut submission)
        .unwrap();
    assert!(matches!(exit, ExecutorExit::Blocked(_)));
    let lease = submission.take_execution_lease().unwrap();
    let _saved = executor.save(lease).unwrap();

    assert_eq!(factory.snapshot_count.load(Ordering::SeqCst), 0);

    executor.destroy().expect("destroy executor");

    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        1,
        "executor destroy with resident task must materialize it"
    );
    let residency = binding.cpu_residency().expect("residency recorded");
    assert!(matches!(
        residency,
        super::residency::TaskCpuResidency::Materialized(_)
    ));

    drop(authority);
}

#[test]
fn test_lazy_vcpu_source_shape_no_guest_cpu_from_resident_lease() {
    let residency_source = include_str!("residency.rs");
    assert!(
        !residency_source.contains("pub fn cpu(&self) -> &GuestCpuState"),
        "TaskCpuResidency must not expose a naked cpu() accessor that could read Resident"
    );
    assert!(
        !residency_source.contains("pub fn guest_cpu_state(&self) -> GuestCpuState"),
        "TaskCpuResidency must not construct GuestCpuState from Resident without materialize"
    );
    assert!(residency_source.contains("pub fn materialize_with"));
}

#[test]
fn test_lazy_vcpu_stale_record_on_reentry_after_other_executor_run_discards_and_overlays() {
    let (kernel, context) = bootstrap(15_005);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(206, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 206);
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let registration = scheduler.register_executor(worker).unwrap();
    let mut executor = factory.create(&registration).unwrap();
    let authority = enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler.take(&registration).unwrap();
    let lease = running.take_lease();

    let task = RunnableTask {
        thread: context.thread().key(),
        generation,
        lease: &lease,
        binding: Arc::clone(&binding),
    };
    executor.load(&task).unwrap();
    let need_resched = AtomicBool::new(false);
    let publish_test_descendant =
        |_c: Arc<carrick_kernel::kernel::Thread>, _g: ExecutionGeneration| Ok(());
    let mut submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &publish_test_descendant,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
        exec_replacement: None,
    };
    let exit = executor
        .run_until_boundary(&need_resched, &mut submission)
        .unwrap();
    assert!(matches!(exit, ExecutorExit::Blocked(_)));
    let lease = submission.take_execution_lease().unwrap();
    let saved = executor.save(lease).unwrap();
    running.restore_lease(saved.into_lease()).unwrap();
    scheduler
        .settle_blocked(running, BlockedReason::HostWait)
        .unwrap();

    let initial_generation = executor.residency_generation();
    assert_eq!(factory.overlay_count.load(Ordering::SeqCst), 1);
    assert_eq!(factory.snapshot_count.load(Ordering::SeqCst), 0);

    // Simulate task running elsewhere (e.g. on executor B):
    // The thread's binding now has Materialized residency with modified state.
    let updated_cpu = test_guest_cpu_state(999);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Materialized(
        updated_cpu,
    ));

    // Wake task and take runnable lease
    scheduler.wake(context.thread().key()).expect("wake task");
    let mut running = scheduler.take(&registration).unwrap();
    let second_gen = running.generation();
    let submission_lease = running.take_lease();

    // Now task returns to executor A!
    // Executor A's resident_task still has the thread key from before, but the
    // thread's token is NOT Resident on executor A at generation G1.
    // Executor A must discard the stale record, bump its residency_generation,
    // and perform an overlay.
    let second_task = RunnableTask {
        thread: context.thread().key(),
        generation: second_gen,
        lease: &submission_lease,
        binding: Arc::clone(&binding),
    };
    executor.load(&second_task).unwrap();

    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        2,
        "stale resident record must force overlay of fresh materialized state"
    );
    assert_ne!(
        executor.residency_generation(),
        initial_generation,
        "stale resident record must advance executor residency_generation"
    );

    drop(second_task);
    running.restore_lease(submission_lease).unwrap();
    scheduler.settle_exited(running).unwrap();
    executor.destroy().unwrap();
    scheduler.unregister_executor(&registration).unwrap();
    drop(authority);
}

#[test]
fn test_lazy_vcpu_cross_executor_claim_waits_for_idle_flush_and_overlays_materialized() {
    let (kernel, context) = bootstrap(15_006);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install_scheduler(&scheduler).unwrap();
    let binding = FakeBinding::new(207, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 207);

    let worker1 = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let reg1 = scheduler.register_executor(worker1).unwrap();
    let mut exec1 = factory.create(&reg1).unwrap();

    let worker2 = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let reg2 = scheduler.register_executor(worker2).unwrap();

    let authority = enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler.take(&reg1).unwrap();
    let lease1 = running.take_lease();

    let task1 = RunnableTask {
        thread: context.thread().key(),
        generation,
        lease: &lease1,
        binding: Arc::clone(&binding),
    };
    exec1.load(&task1).unwrap();
    let need_resched = AtomicBool::new(false);
    let publish_test_descendant =
        |_c: Arc<carrick_kernel::kernel::Thread>, _g: ExecutionGeneration| Ok(());
    let mut submission = ExecutorSubmissionContext {
        registration: None,
        scheduler: &scheduler,
        publish_test_descendant: &publish_test_descendant,
        current: None,
        authority: ExecutionLeaseAuthoritySlot::from(Some(lease1)),
        exec_replacement: None,
    };
    let exit = exec1
        .run_until_boundary(&need_resched, &mut submission)
        .unwrap();
    assert!(matches!(exit, ExecutorExit::Blocked(_)));
    let lease1 = submission.take_execution_lease().unwrap();
    let saved1 = exec1.save(lease1).unwrap();
    running.restore_lease(saved1.into_lease()).unwrap();
    scheduler
        .settle_blocked(running, BlockedReason::HostWait)
        .unwrap();

    assert!(matches!(
        binding.cpu_residency(),
        Some(super::residency::TaskCpuResidency::Resident { executor, .. }) if executor == exec1.id
    ));

    // Wake the task so reg2 can claim it
    scheduler.wake(context.thread().key()).expect("wake task");
    let mut running2 = scheduler.take(&reg2).unwrap();
    let task2_gen = running2.generation();
    let lease2 = running2.take_lease();
    let task2_binding = Arc::clone(&binding);
    let thread_key = context.thread().key();

    let factory_exec2 = Arc::clone(&factory);
    let reg2_for_create = reg2.clone();
    let (load_done_tx, load_done_rx) = std::sync::mpsc::channel();
    let exec2_handle = thread::spawn(move || {
        let mut exec2 = factory_exec2.create(&reg2_for_create).unwrap();
        let task2 = RunnableTask {
            thread: thread_key,
            generation: task2_gen,
            lease: &lease2,
            binding: task2_binding,
        };
        exec2.load(&task2).unwrap();
        load_done_tx.send(()).unwrap();
        exec2.destroy().unwrap();
        lease2
    });

    // Ensure exec2 has entered load and is waiting on condvar
    thread::sleep(Duration::from_millis(50));
    assert!(
        load_done_rx.try_recv().is_err(),
        "exec2 must wait while task is resident on exec1"
    );

    // Exec1 goes idle / flushes resident task
    exec1.flush_resident_task().unwrap();

    // Now exec2 should unblock and complete load
    load_done_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("exec2 unblocked after exec1 flush");
    let lease2 = exec2_handle.join().unwrap();
    running2.restore_lease(lease2).unwrap();
    scheduler.settle_exited(running2).unwrap();

    assert!(matches!(
        binding.cpu_residency(),
        Some(super::residency::TaskCpuResidency::Materialized(_))
    ));
    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        2,
        "cross-executor load must overlay the materialized state"
    );

    exec1.destroy().unwrap();
    scheduler.unregister_executor(&reg1).unwrap();
    scheduler.unregister_executor(&reg2).unwrap();
    drop(authority);
}

#[test]
fn test_lazy_vcpu_cross_executor_pool_execution() {
    let (kernel, context) = bootstrap(15_007);
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(208, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 208);

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
    let authority = enqueue_root(&scheduler, &context, generation);

    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 1);

    // Task blocked and parked.
    // Wake task - any worker in the 2-worker pool can take it.
    scheduler.wake(context.thread().key()).expect("wake task");

    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 2);

    drop(authority);
    pool.shutdown().expect("clean pool shutdown");
}

#[test]
fn test_lazy_vcpu_targeted_flush_request_wakes_owner_and_avoids_broadcast() {
    let (kernel, context) = bootstrap(15_008);
    // 3 guest CPUs so executors 0, 1, 2 bind to CPUs 0, 1, 2.
    let scheduler = Arc::new(Scheduler::new_with_policy(
        kernel,
        Arc::new(GuestCpuPolicy::new(3)),
    ));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(209, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 209);

    // Start 3 workers bound to CPUs 0, 1, 2.
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 3);

    // Pin the task to CPU 0 so Worker 0 executes it first.
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let authority = enqueue_root(&scheduler, &context, generation);

    // Wait until Worker 0 has executed Step::Block.
    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 1);

    // Wait until all 3 workers are parked idle in their condvars.
    let deadline = Instant::now() + Duration::from_secs(5);
    while (scheduler.cpu_waiters(0) == 0
        || scheduler.cpu_waiters(1) == 0
        || scheduler.cpu_waiters(2) == 0)
        && Instant::now() < deadline
    {
        thread::yield_now();
    }
    assert_eq!(scheduler.cpu_waiters(0), 1, "Worker 0 must be parked idle");
    assert_eq!(scheduler.cpu_waiters(1), 1, "Worker 1 must be parked idle");
    assert_eq!(scheduler.cpu_waiters(2), 1, "Worker 2 must be parked idle");

    // Record the baseline wake tickets for all CPUs while parked.
    let ticket0_before = scheduler.cpu_wake_ticket(0);
    let ticket1_before = scheduler.cpu_wake_ticket(1);
    let ticket2_before = scheduler.cpu_wake_ticket(2);

    // Pin the task to CPU 1 so Worker 1 claims it on wake.
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    scheduler.wake(context.thread().key()).expect("wake task");

    // Wait for the task to complete Step::Exit on Worker 1.
    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 2);

    // Assert:
    // 1. Worker 0 (owner) was nudged and woken by the targeted residency flush request.
    let ticket0_after = scheduler.cpu_wake_ticket(0);
    assert!(
        ticket0_after > ticket0_before,
        "Worker 0 must receive a targeted nudge to flush resident registers (before: {ticket0_before}, after: {ticket0_after})"
    );

    // 2. Worker 1 (claimer) was woken by the task submission.
    let ticket1_after = scheduler.cpu_wake_ticket(1);
    assert!(
        ticket1_after > ticket1_before,
        "Worker 1 must be woken by task submission (before: {ticket1_before}, after: {ticket1_after})"
    );

    // 3. Worker 2 (unrelated idle executor) received NO nudge / NO broadcast!
    let ticket2_after = scheduler.cpu_wake_ticket(2);
    assert_eq!(
        ticket2_after, ticket2_before,
        "Worker 2 must NOT receive any nudge or broadcast wake"
    );

    // 4. Claimer overlaid the materialized image.
    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        2,
        "Initial load (1) + cross-executor load overlay (1)"
    );

    drop(authority);
    pool.shutdown().expect("clean pool shutdown");
}

#[test]
fn test_lazy_vcpu_same_executor_reclaim_after_block_with_empty_queue_has_zero_snapshots_and_overlays()
 {
    let (kernel, context) = bootstrap(15_009);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(210, [Step::Block, Step::Exit]);
    factory.install(&context, Arc::clone(&binding));
    let generation = publish(&context, 210);

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &context, generation);

    // Wait until the task blocks.
    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 1);

    // Wait until the worker parks idle with an empty queue.
    let deadline = Instant::now() + Duration::from_secs(5);
    while scheduler.cpu_waiters(0) == 0 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(scheduler.cpu_waiters(0), 1);

    // At this point, the task blocked and the executor parked on an empty queue.
    // Because the unconditional idle flush is removed, no snapshot was taken!
    let snapshots_before_wake = factory.snapshot_count.load(Ordering::SeqCst);
    let overlays_before_wake = factory.overlay_count.load(Ordering::SeqCst);
    assert_eq!(
        snapshots_before_wake, 0,
        "Idle park with empty queue must NOT snapshot resident task"
    );
    assert_eq!(
        overlays_before_wake, 1,
        "Only initial cold boot load performed an overlay"
    );

    // Wake the task so the same executor reclaims it.
    scheduler.wake(context.thread().key()).expect("wake task");

    let deadline = Instant::now() + Duration::from_secs(5);
    while binding.progress.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(binding.progress.load(Ordering::SeqCst), 2);

    // Fast-path reclaim on same executor must perform 0 new snapshots and 0 new overlays!
    assert_eq!(
        factory.snapshot_count.load(Ordering::SeqCst),
        0,
        "Same-executor reclaim after block with empty queue must have 0 snapshots"
    );
    assert_eq!(
        factory.overlay_count.load(Ordering::SeqCst),
        1,
        "Same-executor reclaim after block with empty queue must have 0 overlays"
    );

    drop(authority);
    pool.shutdown().expect("clean pool shutdown");
}

#[test]
fn test_lazy_vcpu_flush_request_in_check_wait_window_not_lost() {
    let (kernel, _context) = bootstrap(15_010);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let worker_kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let reg = scheduler.register_executor(worker_kick).unwrap();

    let arrived = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    scheduler.install_pre_park_gate(Arc::clone(&arrived), Arc::clone(&resume));

    let worker_scheduler = Arc::clone(&scheduler);
    let worker_reg = reg.clone();
    let worker_handle = thread::spawn(move || worker_scheduler.take(&worker_reg));

    // Wait until worker reaches the pre-park gate (inside the check→wait window).
    arrived.wait();

    // While worker is paused in the check→wait window, request a residency flush.
    scheduler.request_residency_flush(reg.id());

    // Resume the worker.
    resume.wait();

    // The worker must observe FlushRequested and not hang or park indefinitely.
    let outcome = worker_handle.join().unwrap();
    assert_eq!(
        outcome.err(),
        Some(carrick_kernel::kernel::RunQueueError::FlushRequested),
        "Flush request in check→wait window must return FlushRequested"
    );

    reg.clear_flush_request();
    scheduler.unregister_executor(&reg).unwrap();
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
enum InjectedExecFailureBoundary {
    ImageReplacement,
    IdentityPagePublication,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn suffix_failure_test_executable() -> tempfile::NamedTempFile {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let mut executable = tempfile::NamedTempFile::new().expect("synthetic executable");
    executable
        .write_all(&crate::vcpu_loop::tests::synthetic_elf(183))
        .expect("write synthetic ELF");
    let mut permissions = executable
        .as_file()
        .metadata()
        .expect("synthetic ELF metadata")
        .permissions();
    permissions.set_mode(0o700);
    executable
        .as_file()
        .set_permissions(permissions)
        .expect("mark synthetic ELF executable");
    executable
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn scripted_guest_execve_engine(path: &str) -> crate::vcpu_loop::tests::CrashCaptureTestEngine {
    const PATH: u64 = 0x30_000;
    const ARGV: u64 = 0x31_000;
    let mut path_bytes = vec![0; 256];
    path_bytes[..path.len()].copy_from_slice(path.as_bytes());
    let guest_memory = [
        (PATH, path_bytes),
        (ARGV, PATH.to_le_bytes().to_vec()),
        (ARGV + 8, 0_u64.to_le_bytes().to_vec()),
    ]
    .into();
    crate::vcpu_loop::tests::CrashCaptureTestEngine {
        next_syscall: Some(carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(221),
            args: [PATH, ARGV, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(221),
        }),
        guest_memory,
        ..Default::default()
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn enable_exec_support_for_test(
    engine: &mut crate::vcpu_loop::tests::CrashCaptureTestEngine,
    context: &carrick_kernel::kernel::KernelContext,
    owner_generation: u64,
) {
    engine.exec_support = true;
    engine.snapshot_cpu = Some(task_state(context, 901).cpu);
    engine.frame_cow_owner_inventory =
        Some(crate::vcpu_loop::fixed_frame_cow_owner_inventory_for_test(
            carrick_hal::ForeignOwnerGeneration::from_backend_counter(
                std::num::NonZeroU64::new(owner_generation).expect("nonzero exec owner generation"),
            ),
        ));
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(Clone)]
struct CrashCaptureProductionFactory {
    engine: Arc<parking_lot::Mutex<crate::vcpu_loop::tests::CrashCaptureTestEngine>>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl PersistentExecutorFactory for CrashCaptureProductionFactory {
    type Executor = CrashCaptureProductionExecutor;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        let executor = registration.id();
        Ok(CrashCaptureProductionExecutor {
            id: executor,
            factory: self.clone(),
            current_quantum: None,
            current_task: None,
        })
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct CrashCaptureProductionExecutor {
    id: ExecutorId,
    factory: CrashCaptureProductionFactory,
    current_quantum: Option<Arc<crate::vcpu_loop::continuation::HvpatchTaskQuantum>>,
    current_task: Option<(ThreadKey, ExecutionGeneration)>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl PersistentExecutor for CrashCaptureProductionExecutor {
    type TaskBinding = crate::vcpu_loop::continuation::HvpatchTaskBinding;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        task.validate_for_load()?;
        self.current_quantum = Some(Arc::clone(task.binding().quantum()));
        self.current_task = Some((task.thread_key(), task.generation()));
        Ok(())
    }

    fn run_until_boundary(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let quantum = self.current_quantum.as_ref().expect("quantum loaded");
        let mut control = HvpatchQuantumControl::for_test(need_resched, submission);
        let mut engine = self.factory.engine.lock();
        let exit = quantum.poll_quantum_with_engine(&mut *engine, &mut control);
        drop(engine);
        Ok(exit)
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        ExecutorCpuReceipt::default()
    }

    fn hardware_kick(&self) -> Result<super::ExactHardwareKick, TrapError> {
        Ok(test_hardware_kick(u64::from(self.id.raw_for_probe())))
    }

    fn save(&mut self, lease: ThreadExecutionLease) -> Result<SavedRunnable, ExecutorSaveError> {
        self.current_quantum = None;
        self.current_task = None;
        Ok(SavedRunnable::new(lease))
    }

    fn invalidate_asid(
        &mut self,
        _generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        if self.current_task.is_some() {
            return Err(TrapError::Hypervisor(
                "CrashCaptureProductionExecutor retained active task across boundary".into(),
            ));
        }
        Ok(())
    }

    fn detach_loaded_task(&mut self) -> Result<(), TrapError> {
        self.current_quantum = None;
        self.current_task = None;
        Ok(())
    }

    fn destroy(self) -> Result<(), TrapError> {
        Ok(())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_production_exec_failure_pool_case(boundary: InjectedExecFailureBoundary, pid: i32) {
    use crate::vcpu_loop::tests::{
        CrashCaptureTestEngine, EndpointTestSignalArrival, EndpointTestSignalPump,
        NoopPlatformFutex,
    };
    use crate::vcpu_loop::{
        HvpatchExternalTerminalSettlement, HvpatchLoopResult, signal_progress_count,
    };

    let (process, context) = crate::hvpatch::process_context_for_tests(pid);
    let dispatcher = SyscallDispatcher::new();
    dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
    let kernel = Arc::new(crate::vcpu_loop::KernelState::new(
        dispatcher,
        Arc::new(EndpointTestSignalPump),
        Arc::new(EndpointTestSignalArrival),
        Some(process.clone()),
        Some(Arc::new(
            crate::vcpu_loop::HvpatchRuntimeDirectory::with_scheduling_policy(Some(Arc::new(
                GuestCpuPolicy::new(1),
            ))),
        )),
    ));
    let runtime = Arc::clone(kernel.hvpatch_runtime.as_ref().unwrap());
    let (scheduler, _) = runtime.continuation_services(context.kernel());
    runtime
        .persistent_bindings()
        .install_scheduler(&scheduler)
        .unwrap();

    let mut initial_state = task_state(&context, 901);
    initial_state.asid_generation = process.asid_generation();
    if let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut initial_state.cpu {
        Arc::make_mut(cpu).asid_generation = process.asid_generation();
    }
    let generation = context
        .thread()
        .publish_initial_task_state(initial_state.clone())
        .expect("publish root state");

    let this_tid = ThreadId::synthetic_for_tests(pid);
    let kicker: Arc<dyn crate::vcpu_loop::VcpuRegistry> =
        Arc::new(carrick_hal::GenericVcpuRegistry::new());
    let platform: Arc<dyn crate::vcpu_loop::PlatformFutex> = Arc::new(NoopPlatformFutex);
    let platform_factory: crate::vcpu_loop::PlatformFutexFactory =
        Arc::new(|_| Arc::new(NoopPlatformFutex));
    let (execution_lease_cell, injected_lease) =
        crate::vcpu_loop::binding::ExecutionLeaseCell::injected();

    let mut state = crate::vcpu_loop::ThreadRuntimeState::<CrashCaptureTestEngine>::new(
        Arc::new(crate::vcpu_loop::ThreadRegistry::new(this_tid)),
        Arc::new(crate::vcpu_loop::FutexTable::new()),
        platform,
        platform_factory,
        kernel.process_fork_barrier.clone(),
        kernel.crash_capture.clone(),
        Some(Arc::clone(context.thread())),
        Some(process.pid()),
        context.thread().key().tid,
        kernel.fatal_signal.current_generation(),
        this_tid,
        Arc::new(parking_lot::Mutex::new(Vec::new())),
        Arc::clone(&kicker),
        carrick_hal::InGuestFlag::for_guest_thread(),
        1_000,
    );
    state.execution_lease = execution_lease_cell;
    state.service_kernel_context = Some(context.retain_exact());
    state.guest_execution = Some(
        kernel
            .dispatcher
            .enter_mm_executor_for_thread(
                Some(Arc::clone(context.thread())),
                kicker,
                this_tid,
                crate::vcpu_loop::test_execution_slot(),
            )
            .expect("context-boundary MM participation"),
    );

    let executable = suffix_failure_test_executable();
    let path = executable.path().to_string_lossy().into_owned();
    let mut engine = scripted_guest_execve_engine(&path);
    enable_exec_support_for_test(&mut engine, &context, pid as u64);

    match boundary {
        InjectedExecFailureBoundary::ImageReplacement => {
            engine.fail_execve_into = Some("injected execve_into failure".to_string());
        }
        InjectedExecFailureBoundary::IdentityPagePublication => {
            state.install_exec_terminal_context_failpoint_for_test(
                crate::vcpu_loop::exec::ExecTerminalContextFailpoint::IdentityPublication,
            );
        }
    }

    let root_result = HvpatchLoopResult::pending();
    let root_completion = crate::vcpu_loop::continuation::LogicalJobCompletion::pending();
    let root_settlement =
        HvpatchExternalTerminalSettlement::new(root_result, root_completion.clone());
    crate::vcpu_loop::enroll_persistent_process_member(&state.threads, &root_settlement);

    let production = crate::vcpu_loop::binding::ProductionHvpatchLoopJob {
        kernel: Arc::clone(&kernel),
        state,
        phase: crate::vcpu_loop::HvpatchProductionPhase::Resident,
        registration_wait: None,
        slot_wait: None,
        terminal_settlement: root_settlement,
        terminal_result: None,
        completion: root_completion.clone(),
        traps: 0,
        budget_floor: 0,
        seen_signal_progress: signal_progress_count(),
        last_signal_progress: Instant::now(),
        terminal_runtime: crate::vcpu_loop::binding::PersistentTerminalRuntimeState::Resident,
        pending_terminal_retirement: None,
        pending_terminal_inventory: None,
        external_exec: None,
    };
    let job = crate::vcpu_loop::binding::HvpatchLoopJob::production(production, injected_lease);
    let quantum = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
        Box::new(job),
        root_completion,
    ));
    let binding = Arc::new(crate::vcpu_loop::continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: process.asid_generation(),
        },
        quantum,
        Box::new(crate::vcpu_loop::executor::HvpatchTaskEngineBindingState::<
            crate::vcpu_loop::HvfPersistentCarrier,
        >::test_only()),
    ));

    let dormant = runtime
        .persistent_bindings()
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Root,
            None,
            Arc::clone(context.thread()),
            generation,
            Arc::clone(&binding),
        )
        .expect("prepare dormant root");

    activate_hvpatch_test_submission(
        dormant,
        &scheduler,
        &context,
        &initial_state,
        generation,
        binding.as_ref(),
    );

    // Enqueue a subsequent descendant follow-on task to prove worker survives and executes cleanly
    let follow_child = process_child(context.kernel(), &context, pid + 1_000, "follow-child");
    let follow_state = task_state(&follow_child, 902);
    let follow_generation = follow_child
        .thread()
        .publish_initial_task_state(follow_state.clone())
        .expect("publish follow-on state");
    let follow_binding = hvpatch_test_binding(&follow_child, &follow_state, 902);
    let root_grant = (context.thread().key(), generation);
    let root_authority = runtime
        .persistent_bindings()
        .take_submission_authority(root_grant.0, root_grant.1)
        .expect("worker-held root grant");
    let follow_submission = runtime
        .persistent_bindings()
        .prepare_submission(
            &scheduler,
            TaskSubmissionShape::Descendant { grant: root_grant },
            Some(&root_authority),
            Arc::clone(follow_child.thread()),
            follow_generation,
            Arc::clone(&follow_binding),
        )
        .expect("prepare follow-on descendant");
    activate_hvpatch_test_submission(
        follow_submission,
        &scheduler,
        &follow_child,
        &follow_state,
        follow_generation,
        follow_binding.as_ref(),
    );
    runtime
        .persistent_bindings()
        .restore_submission_authority(root_authority)
        .expect("restore root authority");

    let factory = Arc::new(CrashCaptureProductionFactory {
        engine: Arc::new(parking_lot::Mutex::new(engine)),
    });

    let pool = ExecutorPool::start(
        config(1),
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(runtime.persistent_bindings()),
        ExecutorBoundaryAudit::production(),
    )
    .expect("start executor pool");

    // A preemption before the failing exec (a loaded host can expire the
    // quantum between claim and load) settles the root runnable and runs it
    // again at a later generation; the exit it reaches is the same.
    pool.wait_for_event(
        |event| {
            matches!(
                event,
                ExecutorPoolEvent::SettledExited { thread, generation: g }
                    if *thread == context.thread().key() && *g >= generation
            )
        },
        Duration::from_secs(5),
    )
    .expect("worker settled exited on real production exec predecessor failure");

    // The predecessor thread must be in Exited state in the kernel
    assert!(
        matches!(
            context.thread().execution_state(),
            ThreadExecutionState::Exited { .. }
        ),
        "predecessor thread must be in Exited execution state"
    );

    // The predecessor binding must be retired from the directory
    assert!(
        runtime
            .persistent_bindings()
            .resolve(context.thread().key(), generation)
            .is_err(),
        "predecessor binding must be retired from the binding directory"
    );

    // Surviving worker executes and settles the follow-on task
    pool.wait_for_event(
        |event| {
            matches!(
                event,
                ExecutorPoolEvent::SettledExited { thread, generation: g }
                    if *thread == follow_child.thread().key() && *g == follow_generation
            )
        },
        Duration::from_secs(5),
    )
    .expect("follow-on task settled exited on surviving worker");

    assert!(
        matches!(
            follow_child.thread().execution_state(),
            ThreadExecutionState::Exited { .. }
        ),
        "follow-on thread must be in Exited execution state"
    );

    let report = pool
        .shutdown()
        .expect("clean pool shutdown with healthy surviving workers");

    let predecessor_settled_count = report
        .events()
        .iter()
        .filter(|r| {
            matches!(
                r.event,
                ExecutorPoolEvent::SettledExited { thread, generation: g }
                    if thread == context.thread().key() && g >= generation
            )
        })
        .count();
    assert_eq!(
        predecessor_settled_count, 1,
        "predecessor settlement must be SettledExited exactly once"
    );

    assert!(
        report
            .events()
            .iter()
            .all(|r| !matches!(r.event, ExecutorPoolEvent::Failed { .. })),
        "no executor worker failed during production exec failure settlement or follow-on execution"
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn test_production_exec_failure_at_image_replacement_settles_in_executor_pool() {
    run_production_exec_failure_pool_case(InjectedExecFailureBoundary::ImageReplacement, 74_280);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn test_production_exec_failure_at_identity_publication_settles_in_executor_pool() {
    run_production_exec_failure_pool_case(
        InjectedExecFailureBoundary::IdentityPagePublication,
        74_290,
    );
}

#[test]
fn preemption_driver_duplicate_attachment_fails_with_typed_error() {
    let (kernel, _root) = bootstrap(68_100);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());

    let mut driver =
        PreemptionDriver::start(Arc::clone(&scheduler)).expect("first preemption driver starts");
    assert!(scheduler.is_preemption_driver_attached());

    let second_driver_err = PreemptionDriver::start(Arc::clone(&scheduler))
        .expect_err("duplicate preemption driver should fail");
    assert_eq!(second_driver_err, PreemptionDriverError::AlreadyAttached);

    let pool_err = ExecutorPool::start(
        config(1),
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .expect_err("pool start on already-attached scheduler should fail");

    assert_eq!(
        pool_err.driver_error(),
        Some(&PreemptionDriverError::AlreadyAttached)
    );
    // The refusal comes before any worker exists. A worker created first
    // could already be parked in the run queue, where the startup rollback's
    // `Stop` command cannot reach it, and the rollback join would hang.
    assert_eq!(
        factory.create_calls.load(Ordering::SeqCst),
        0,
        "a refused preemption-driver attachment must not create any executor"
    );

    driver.shutdown();
    assert!(!scheduler.is_preemption_driver_attached());
}

#[test]
fn preemption_driver_foreign_zone_claim_refuses_pool_before_workers() {
    if crate::carrier::tests::isolated_fixture_process(&[("CARRICK_FAIR_PREEMPTION", "1")]) {
        return;
    }
    use carrick_el1_abi::SlotId;
    use carrick_sched_core::OwedPasses;

    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);
    let region = carrick_test_support::TestEl1Region::zeroed();
    let _published = host_globals.publish_el1_region(region.as_ptr());
    let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
    let slot = SlotId::new(0);
    zone.drive(slot, 1, &OwedPasses::new());
    zone.publish_slot(slot, 0x4142_8000, Some(0), 0, &OwedPasses::new());

    let (owner_kernel, _owner_root) = bootstrap(68_122);
    let owner = Arc::new(single_cpu_scheduler(owner_kernel));
    let mut driver = PreemptionDriver::start(Arc::clone(&owner)).expect("owner driver starts");
    assert!(zone.slot_host_fairness_owner(slot));

    let (foreign_kernel, _foreign_root) = bootstrap(68_123);
    let foreign = Arc::new(single_cpu_scheduler(foreign_kernel));
    let factory = Arc::new(FakeFactory::default());
    let error = ExecutorPool::start(
        config(1),
        Arc::clone(&foreign),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .expect_err("foreign pool must not start without a fairness driver");
    assert_eq!(
        error.driver_error(),
        Some(&PreemptionDriverError::FairnessZoneClaimed)
    );
    assert_eq!(factory.create_calls.load(Ordering::SeqCst), 0);
    assert!(!foreign.is_preemption_driver_attached());
    assert_eq!(Arc::strong_count(&foreign), 1, "refused worker is joined");
    assert!(
        zone.slot_host_fairness_owner(slot),
        "foreign refusal leaves the owner bit intact"
    );

    driver.shutdown();
    assert!(!zone.slot_host_fairness_owner(slot));
}

#[test]
fn preemption_driver_close_before_start_shuts_down_cleanly() {
    let (kernel, _root) = bootstrap(68_101);
    let scheduler = Arc::new(Scheduler::new(kernel));

    scheduler.close();

    assert!(matches!(
        PreemptionDriver::start(Arc::clone(&scheduler)),
        Err(PreemptionDriverError::SchedulerClosed)
    ));
    assert!(!scheduler.is_preemption_driver_attached());
    assert_eq!(Arc::strong_count(&scheduler), 1, "refused worker is joined");
}

// The running task remains owned by this test until shutdown is observed.
// A stopped driver must not depend on task settlement or advancing its clock.
fn preemption_driver_shutdown_under_held_deadline(close_at_expiry: bool) {
    use carrick_kernel::kernel::scheduler::preemption::{ManualClock, MonotonicClock};
    #[derive(Clone, Debug)]
    struct NotifyKick(std::sync::mpsc::Sender<()>);
    impl carrick_hal::VcpuKick for NotifyKick {
        fn kick(&self) {
            let _ = self.0.send(());
        }
    }
    let (kernel, root) = bootstrap(if close_at_expiry { 68_102 } else { 68_103 });
    root.thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let peer = sibling(&kernel, &root, 78_103);
    publish(&root, 102);
    publish(&peer, 103);
    let start = Instant::now();
    let clock = Arc::new(ManualClock::new(start));
    let scheduler = Arc::new(Scheduler::new_with_policy_and_clock(
        kernel,
        Arc::new(GuestCpuPolicy::new(1)),
        clock.clone(),
    ));
    clock.attach_condvar(scheduler.preemption_condvar());
    let (kick_tx, kick_rx) = std::sync::mpsc::channel();
    let worker = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let executor = scheduler.register_executor(worker.clone()).unwrap();
    scheduler.make_runnable(root.thread().key()).unwrap();
    let running = scheduler.take(&executor).unwrap();
    assert!(
        worker.publish_hardware(
            super::ExactHardwareKick::new(
                Box::new(NotifyKick(kick_tx)),
                102,
                super::current_owner_thread_port()
            )
            .unwrap()
        )
    );
    scheduler.make_runnable(peer.thread().key()).unwrap();
    let _ = kick_rx.try_iter().count();
    let (wait_tx, wait_rx) = std::sync::mpsc::channel();
    scheduler.observe_preemption_waits(wait_tx);
    let mut driver = PreemptionDriver::start(Arc::clone(&scheduler)).unwrap();
    assert!(driver.is_enabled());
    let deadline = wait_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("driver reached deadline wait")
        .expect("installed future deadline");
    assert!(deadline > clock.now());
    if close_at_expiry {
        scheduler.advance_preemption_test_clock(&clock, deadline.duration_since(start));
        kick_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("expiry delivered a kick");
        scheduler.close();
    }
    let held_time = clock.now();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let shutdown = std::thread::spawn(move || {
        driver.shutdown();
        done_tx.send(()).expect("shutdown result");
    });
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("shutdown waited for held task/deadline");
    assert_eq!(clock.now(), held_time, "test still owns clock progression");
    assert_eq!(
        running.thread().key(),
        root.thread().key(),
        "test still owns the running task"
    );
    assert!(!scheduler.is_preemption_driver_attached());
    shutdown.join().unwrap();
    scheduler.settle_exited(running).unwrap();
    scheduler.unregister_executor(&executor).unwrap();
}

#[test]
fn preemption_driver_close_during_expiry_wakes_and_terminates() {
    preemption_driver_shutdown_under_held_deadline(true);
}

#[test]
fn preemption_driver_shutdown_with_future_deadline() {
    preemption_driver_shutdown_under_held_deadline(false);
}

#[test]
fn preemption_driver_disabled_via_env_var() {
    if crate::carrier::tests::isolated_fixture_process(&[("CARRICK_FAIR_PREEMPTION", "0")]) {
        return;
    }
    assert_eq!(std::env::var("CARRICK_FAIR_PREEMPTION").as_deref(), Ok("0"));
    let (kernel, root) = bootstrap(68_104);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(401, [Step::Exit]);
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    binding.notify_on_terminal_settlement(settled_tx);
    factory.install(&root, Arc::clone(&binding));

    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    let authority = enqueue_root(&scheduler, &root, publish(&root, 401));
    drop(authority);
    settled_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("binding settled");
    let report = pool.shutdown().expect("clean pool shutdown");
    assert!(!report.fair_preemption_enabled());
}

/// #4142 review P1: the production `PreemptionDriver::start` owns host
/// fairness only while its driver thread runs. With
/// `CARRICK_FAIR_PREEMPTION=0` no driver runs, so the zone keeps EL1's own
/// slice clock on a host-loaded slot (`slice_end` is armed); with a running
/// driver the slot's fairness is the neutral scheduler's (`slice_end` is
/// `None`) until `shutdown` hands it back.
fn preemption_driver_host_fairness_case(enabled: bool, tid: i32) {
    use carrick_el1_abi::SlotId;
    use carrick_sched_core::OwedPasses;
    const MM: u64 = 0x4142_7000;
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);
    let region = carrick_test_support::TestEl1Region::zeroed();
    let _published = host_globals.publish_el1_region(region.as_ptr());
    let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
    let slot = SlotId::new(0);
    zone.drive(slot, 1, &OwedPasses::new());
    zone.publish_slot(slot, MM, Some(0), 0, &OwedPasses::new());
    assert!(
        zone.occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, MM)
    );
    zone.enter_guest(slot);
    let queued = zone
        .alloc_record(carrick_sched_core::ThreadIdentity {
            tid: 4142,
            serial: 41_420,
            mm: MM,
            file_table: 3,
            generation: 1,
            ..Default::default()
        })
        .unwrap();
    assert!(zone.mark_native_owned(queued));
    assert!(
        zone.requeue_preempted(slot, queued, &OwedPasses::new())
            .is_queued()
    );
    assert!(!zone.slot_host_fairness_owner(slot));
    assert!(zone.slice_end(slot, 100, 200).is_some());

    let (kernel, _root) = bootstrap(tid);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let mut driver = PreemptionDriver::start(Arc::clone(&scheduler)).expect("driver starts");
    assert_eq!(driver.is_enabled(), enabled);
    assert!(scheduler.is_preemption_driver_attached());
    assert_eq!(
        zone.slot_host_fairness_owner(slot),
        enabled,
        "only a running driver thread owns host fairness"
    );
    assert_eq!(
        zone.slice_end(slot, 100, 200).is_some(),
        !enabled,
        "EL1's slice clock serves the queued ring thread unless a driver runs"
    );

    driver.shutdown();
    assert!(!scheduler.is_preemption_driver_attached());
    assert!(
        !zone.slot_host_fairness_owner(slot),
        "shutdown hands fairness back to EL1"
    );
    assert!(zone.slice_end(slot, 100, 200).is_some());
}

#[test]
fn preemption_driver_running_owns_host_fairness_until_shutdown() {
    if crate::carrier::tests::isolated_fixture_process(&[("CARRICK_FAIR_PREEMPTION", "1")]) {
        return;
    }
    preemption_driver_host_fairness_case(true, 68_120);
}

#[test]
fn preemption_driver_disabled_via_env_var_leaves_fairness_to_el1() {
    if crate::carrier::tests::isolated_fixture_process(&[("CARRICK_FAIR_PREEMPTION", "0")]) {
        return;
    }
    assert_eq!(std::env::var("CARRICK_FAIR_PREEMPTION").as_deref(), Ok("0"));
    preemption_driver_host_fairness_case(false, 68_121);
}

#[test]
fn preemption_driver_worker_failure_allows_clean_shutdown() {
    let (kernel, context) = bootstrap(68_105);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory::default());
    factory.install(&context, FakeBinding::new(96, [Step::PanicRun]));
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
    assert!(scheduler.is_preemption_driver_attached());
    let authority = enqueue_root(&scheduler, &context, publish(&context, 96));
    drop(authority);

    let err = pool
        .shutdown()
        .expect_err("panicked worker must cause shutdown error");
    assert_eq!(err.retired_workers(), 1);
    assert!(!scheduler.is_preemption_driver_attached());
}

#[test]
fn shutdown_kick_wakes_guest_parked_worker_and_treats_preemption_after_close_as_clean_stop() {
    fn observe_shutdown_close(
        scheduler: &Scheduler,
        factory: &FakeFactory,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        scheduler.install_close_census_gate(arrived_tx, resume_rx);
        factory.notify_hardware_kicks.store(true, Ordering::Release);
        (arrived_rx, resume_tx)
    }

    // Ordinary preemption before close is legal. Arm the exact executor's
    // hardware-kick notification only after the fairness driver has stopped
    // and shutdown has published Closing, before it kicks the active worker.
    // Part (a): without the shutdown kick, a worker parked in guest at shutdown
    // does not join when the queue closes; it stays stuck until its bounded
    // guest-compute deadline fails the worker.
    {
        let (kernel, parked) = bootstrap(68_106);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let factory = Arc::new(FakeFactory::default());
        let (close_arrived, resume_close) = observe_shutdown_close(&scheduler, &factory);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let binding = FakeBinding::new(501, [Step::ComputeUntilNotifiedKick]);
        *binding.run_notification.lock() = Some(entered_tx);
        let (armed_tx, armed_rx) = std::sync::mpsc::channel();
        *binding.shutdown_kick_armed.lock() = Some(armed_rx);
        factory.install(&parked, binding);
        let mut pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);
        pool.disable_shutdown_kick_for_test();
        let authority = enqueue_root(&scheduler, &parked, publish(&parked, 501));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("guest compute entered");
        drop(authority);

        let (tx, rx) = std::sync::mpsc::channel();
        let shutdown_deadline = Instant::now() + Duration::from_secs(5);
        let join_handle = thread::spawn(move || {
            let _ = tx.send(pool.shutdown());
        });
        close_arrived
            .recv_timeout(shutdown_deadline.saturating_duration_since(Instant::now()))
            .expect("shutdown published close before the negative kick control");
        factory.hardware_kicks_armed.store(true, Ordering::Release);
        armed_tx.send(()).expect("arm guest compute kick wait");
        resume_close.send(()).expect("release close census");
        let err = rx
            .recv_timeout(shutdown_deadline.saturating_duration_since(Instant::now()))
            .expect("bounded guest-park deadline completes")
            .expect_err("without shutdown kick, guest-parked worker hits its bounded deadline");
        assert!(
            err.to_string()
                .contains("fake compute task was never kicked"),
            "unexpected error without shutdown kick: {err}"
        );
        join_handle.join().expect("shutdown thread joins");
    }

    // Part (a, positive) & Part (b): with the shutdown kick enabled, a worker
    // parked/running in guest compute at shutdown while another task has already
    // succeeded is interrupted by the kick, joins promptly, and settles its
    // kick-induced Preempted exit after close as a clean stop (never requeueing
    // into the closing/closed scheduler or turning the completed run into a failure).
    {
        let (kernel, root) = bootstrap(68_107);
        root.thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
        let peer = sibling(&kernel, &root, 68_108);
        peer.thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
        let scheduler = Arc::new(Scheduler::new_with_policy(
            kernel,
            Arc::new(GuestCpuPolicy::new(2)),
        ));
        let factory = Arc::new(FakeFactory::default());
        let (close_arrived, resume_close) = observe_shutdown_close(&scheduler, &factory);
        let (root_settled_tx, root_settled_rx) = std::sync::mpsc::channel();
        let root_binding = FakeBinding::new(502, [Step::Exit]);
        root_binding.notify_on_terminal_settlement(root_settled_tx);
        factory.install(&root, root_binding);

        let (peer_entered_tx, peer_entered_rx) = std::sync::mpsc::channel();
        let peer_binding = FakeBinding::new(
            503,
            [
                Step::ComputeUntilNotifiedKick,
                Step::ComputeUntilNotifiedKick,
            ],
        );
        *peer_binding.run_notification.lock() = Some(peer_entered_tx);
        let (armed_tx, armed_rx) = std::sync::mpsc::channel();
        *peer_binding.shutdown_kick_armed.lock() = Some(armed_rx);
        factory.install(&peer, peer_binding);

        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 2);
        pool.submit_root(Arc::clone(root.thread()), publish(&root, 502))
            .expect("submit root task");
        pool.submit_root(Arc::clone(peer.thread()), publish(&peer, 503))
            .expect("submit peer guest-compute task");

        root_settled_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("root task completes before shutdown");
        peer_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer guest compute entered");

        let (tx, rx) = std::sync::mpsc::channel();
        let shutdown_deadline = Instant::now() + Duration::from_millis(500);
        let join_handle = thread::spawn(move || {
            let _ = tx.send(pool.shutdown());
        });
        close_arrived
            .recv_timeout(shutdown_deadline.saturating_duration_since(Instant::now()))
            .expect("shutdown published close before the positive kick control");
        factory.hardware_kicks_armed.store(true, Ordering::Release);
        armed_tx.send(()).expect("arm guest compute kick wait");
        resume_close.send(()).expect("release close census");
        let report = rx
            .recv_timeout(shutdown_deadline.saturating_duration_since(Instant::now()))
            .expect("shutdown kick wakes guest-parked worker within bounded deadline")
            .expect("kick-induced preemption after close must be treated as a clean stop");
        join_handle.join().expect("shutdown thread joins");

        assert_eq!(report.joined(), 2);
        assert!(matches!(
            root.thread().execution_state(),
            ThreadExecutionState::Exited { .. }
        ));
        let events = factory.events.lock();
        let peer_runs = events
            .iter()
            .filter(|event| {
                event.kind == BackendEventKind::Run
                    && event
                        .task
                        .is_some_and(|(key, _)| key == peer.thread().key())
            })
            .count();
        assert_eq!(
            peer_runs, 1,
            "shutdown-kicked task must stop cleanly after close instead of requeueing for a second quantum"
        );
    }
}

#[test]
fn shutdown_kick_stays_set_when_a_closing_worker_claims_a_row() {
    let (kernel, root) = bootstrap(68_109);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let receipts = Arc::new(ReceiptLog::default());
    let kick = Arc::new(WorkerKick::new(receipts));
    let registration = scheduler
        .register_executor(Arc::clone(&kick) as Arc<dyn ExecutorKick>)
        .expect("register worker");
    let authority = enqueue_root(&scheduler, &root, publish(&root, 504));
    drop(authority);
    kick.interrupt_for_shutdown();
    let running = scheduler.take(&registration).expect("claim closing row");
    assert!(
        kick.is_shutdown_interrupted(),
        "a row claimed after close must observe the sticky shutdown before guest entry"
    );
    scheduler
        .settle_blocked(running, BlockedReason::HostWait)
        .expect("settle claimed row");
    scheduler
        .unregister_executor(&registration)
        .expect("unregister worker");
}

/// #1106: fairness must reach a host fallback row even while a compute
/// thread replenishes the same CPU's guest-service queue every quantum.
/// This uses real queue publication and selection, with no VM or clock wait.
#[test]
fn serial_host_fallback_reader_is_not_starved_by_compute_services() {
    serial_host_mixed_queue_progress(true);
}

#[test]
fn serial_host_zone_service_is_not_starved_by_host_compute_rows() {
    serial_host_mixed_queue_progress(false);
}

fn serial_host_mixed_queue_progress(compute_in_zone: bool) {
    use carrick_el1_abi::SlotId;

    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.as_mut_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    zone.publish_carrier_cpu_count(1);
    let slot = SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, 3, Some(0), 0, &carrick_sched_core::OwedPasses::new());

    let (kernel, compute) = bootstrap(19_746);
    compute
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let reader = sibling(&kernel, &compute, 19_747);
    publish(&compute, 101);
    publish(&reader, 102);
    let mapped = if compute_in_zone { &compute } else { &reader };
    let control = mapped.thread().control_slot();
    // SAFETY: the retained control is directly mapped for this VM-free owner.
    unsafe {
        control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
            core::ptr::from_ref(control).expose_provenance() as u64,
        ));
    }
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let executor = scheduler
        .register_executor_bound(
            kick.clone() as Arc<dyn ExecutorKick>,
            Some(GuestCpuId::new(0)),
            false,
        )
        .unwrap();
    let mut backend = FakeFactory::default().create(&executor).unwrap();
    backend.idle_slot = Some(slot);
    crate::host_globals_tests::with_test_zone(zone, || {
        // One owner can be placed in the guest. The other cannot yet:
        // its control authority has not been mapped, so publication retains
        // it in the host fallback queue. Exercise both priority directions.
        scheduler.make_runnable(compute.thread().key()).unwrap();
        scheduler.make_runnable(reader.thread().key()).unwrap();
        assert_eq!(zone.slot(slot).queued(), 1);
        assert_eq!(scheduler.scheduler_summary().host_queued, 1);
        let mut progressed = false;
        let mut picks = 0;
        for _ in 0..4 {
            picks += 1;
            let running = super::next_runnable(&scheduler, &mut backend, &executor, &kick)
                .unwrap_or_else(|_| panic!("queue selection refused"))
                .expect("one of two runnable threads must be selected");
            if running.thread_key() == reader.thread().key() {
                scheduler.settle_exited(running).unwrap();
                progressed = true;
                break;
            }
            assert_eq!(running.thread_key(), compute.thread().key());
            scheduler.settle_runnable_successor(running).unwrap();
        }
        let placements = zone
            .counters
            .host_service_placements
            .load(Ordering::Relaxed);
        assert!(
            progressed && picks == 2 && placements <= 2,
            "mixed queue FIFO/progress budget failed: placements={placements}, picks={picks}, progressed={progressed}"
        );
        let running = super::next_runnable(&scheduler, &mut backend, &executor, &kick)
            .unwrap_or_else(|_| panic!("compute service refused"))
            .unwrap();
        assert_eq!(running.thread_key(), compute.thread().key());
        scheduler.settle_exited(running).unwrap();
        assert_eq!(zone.slot(slot).queued(), 0);
        assert_eq!(scheduler.queued_len(), 0);
    });
}

/// A host-returned service must wake the executor's CURRENT idle mailbox,
/// even after the executor relinquished its creation-time mailbox. The wake
/// lands after next_runnable's last scan and before effective guest entry:
/// a transient hardware exit alone cannot make the host row reachable.
#[test]
fn serial_host_captured_service_after_self_affinity_and_futex_wakes_current_idle_slot() {
    use carrick_el1_abi::{CurrentTask, SlotId};
    use carrick_kernel::kernel::continuation::CarrierWaitService;

    #[derive(Clone)]
    struct CreationMailboxKick(usize);
    impl carrick_hal::VcpuKick for CreationMailboxKick {
        fn kick(&self) {
            // The real persistent HVF handle retains this slot at creation.
            // The hardware exit is deliberately before effective guest entry.
            carrick_el1_abi::mark_pending_host_work(self.0);
        }
    }
    struct ResetHandbackPublisher;
    impl Drop for ResetHandbackPublisher {
        fn drop(&mut self) {
            carrick_kernel::el1_zone::register_handback_publisher(Arc::new(|_| {}));
        }
    }

    let (process, context) = crate::hvpatch::process_context_for_tests(14_231);
    context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(1)));
    let scheduler = Arc::new(Scheduler::new_with_policy(
        Arc::clone(context.kernel()),
        Arc::new(GuestCpuPolicy::new(2)),
    ));
    let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    assert!(
        kick.publish_hardware(
            super::ExactHardwareKick::new(
                Box::new(CreationMailboxKick(0)),
                1,
                super::current_owner_thread_port(),
            )
            .unwrap()
        )
    );
    let destination = scheduler
        .register_executor_bound(kick.clone(), Some(GuestCpuId::new(0)), false)
        .unwrap();
    let origin = scheduler
        .register_executor_bound(
            Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))),
            Some(GuestCpuId::new(1)),
            false,
        )
        .unwrap();
    publish(&context, 231);
    scheduler.make_runnable(context.thread().key()).unwrap();
    let running = scheduler.take(&origin).unwrap();
    assert_eq!(running.guest_cpu(), GuestCpuId::new(1));

    // A real self sched_setaffinity changes the current authority to CPU 0.
    let dispatcher = SyscallDispatcher::new();
    dispatcher.bind_hvpatch_process(Arc::new(process));
    let registry = crate::thread::ThreadRegistry::new(context.thread().registry_id());
    let futex = crate::thread::FutexTable::new();
    let mut memory =
        carrick_kernel::dispatch::LinearMemory::new(0x8000, 1u64.to_le_bytes().to_vec());
    let current = context
        .task_binding()
        .capture(context.thread().key().tid)
        .unwrap();
    let mut mm_executor = dispatcher.enter_mm_executor().unwrap();
    let result = dispatcher
        .dispatch_threaded_with_mm_executor(
            &mut mm_executor,
            &current,
            SyscallRequest::new(122, SyscallArgs::from([0, 8, 0x8000, 0, 0, 0])),
            &mut memory,
            &crate::compat::CompatReporter::default(),
            carrick_kernel::dispatch::ThreadCtx::new(
                context.thread().registry_id(),
                &registry,
                &futex,
            ),
        )
        .unwrap();
    assert!(matches!(result, DispatchOutcome::Returned { value: 0 }));
    assert_eq!(context.thread().affinity().words()[0], 1);
    drop(mm_executor);

    // Complete the scheduling boundary before the next guest syscall.
    scheduler.settle_runnable(running).unwrap();
    assert!(scheduler.try_take(&origin).unwrap().is_none());
    let running = scheduler.take(&destination).unwrap();
    assert_eq!(running.guest_cpu(), GuestCpuId::new(0));
    let current = context
        .task_binding()
        .capture(context.thread().key().tid)
        .unwrap();

    // Enroll and settle the actual shared-futex continuation; its producer
    // will wake it while the destination is entering its guest idle lane.
    let word = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (futex_key, continuation) = shared_futex_wait_continuation(
        &current,
        Some(running.lease()),
        running.generation(),
        &word,
    );
    let waits = CarrierWaitService::new(Arc::clone(&scheduler));
    let mut registration = waits.prepare_registration(&continuation);
    waits.enroll(&mut registration).unwrap();
    scheduler
        .settle_blocked_continuation(running, continuation, registration)
        .unwrap();
    assert_eq!(scheduler.queued_len(), 0);

    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.as_mut_ptr());
    let _reset_handback = ResetHandbackPublisher;
    let zone = carrick_el1_abi::zone_tables().unwrap();
    zone.publish_carrier_cpu_count(2);
    let (donor, idle) = (SlotId::new(0), SlotId::new(12));
    zone.drive(donor, 7, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(donor, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    // The idle vCPU has a new mailbox, unlike its creation-time hardware kick.
    zone.drive(idle, 8, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(idle, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    zone.step_away(
        idle,
        8,
        &mut |_| panic!("empty idle slot"),
        &mut |_| {},
        &carrick_sched_core::OwedPasses::new(),
    );
    let control = context.thread().control_slot();
    // SAFETY: this retained control is directly mapped in the VM-free fixture.
    unsafe {
        control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
            core::ptr::from_ref(control).expose_provenance() as u64,
        ));
    }
    let captured = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let publish_scheduler = scheduler.clone();
    let captured_by_publisher = captured.clone();
    carrick_kernel::el1_zone::register_handback_publisher(Arc::new(move |event| match event {
        carrick_kernel::el1_zone::HandbackEvent::DeferredCaptured(records) => {
            captured_by_publisher.lock().extend_from_slice(records)
        }
        carrick_kernel::el1_zone::HandbackEvent::Ready(record) => {
            publish_scheduler.publish_zone_handback(record)
        }
        carrick_kernel::el1_zone::HandbackEvent::NativeDeadlineChanged => {}
        carrick_kernel::el1_zone::HandbackEvent::NativeQueued => {
            publish_scheduler.poke_executor_control()
        }
        carrick_kernel::el1_zone::HandbackEvent::ZoneDemandChanged => {
            publish_scheduler.recompute_demand()
        }
    }));
    let mut backend = FakeFactory::default().create(&destination).unwrap();
    backend.idle_slot = Some(idle);
    let wake_scheduler = scheduler.clone();
    let wake_captured = captured.clone();
    backend.idle_entry = Some(Box::new(move || {
        let _word = word; // Keep the real futex word alive through notification.
        assert_eq!(
            wake_scheduler
                .kernel()
                .shared_futex()
                .table()
                .wake(futex_key, 1),
            1
        );
        assert_eq!(zone.slot(donor).queued(), 1);
        carrick_kernel::el1_zone::step_away_from_slot(donor, 7).expect("step away");
        assert_eq!(wake_captured.lock().len(), 1);
        assert_eq!(zone.slot(donor).queued(), 0);
        assert_eq!(zone.slot(idle).queued(), 0);
        assert_eq!(wake_scheduler.queued_len(), 1);
        zone.step_back(idle, 8, &carrick_sched_core::OwedPasses::new());
        // The actual EL1 idle owner must observe the durable host work. A
        // FakeCpu WFI without any pending event fails instead of hanging.
        // SAFETY: aligned, retained ABI storage for this exact mailbox slot.
        let task = unsafe {
            &*((region
                .as_ptr()
                .add(carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize)
                as *const CurrentTask)
                .add(usize::from(idle.raw())))
        };
        let mut cpu = carrick_el1_linux::sched::FakeCpu::default();
        let counters = carrick_el1_abi::Counters::default();
        let mut sched = carrick_el1_linux::sched::Sched {
            zone,
            slot: idle,
            task,
            cpu: &mut cpu,
            user: &carrick_el1_linux::sched::HardwareUserWord,
            counters: &counters,
            handoff: None,
        };
        assert_eq!(
            sched.idle(&mut carrick_el1_abi::TrapFrame::default(), u64::MAX),
            carrick_core::Served::Idle
        );
        assert_eq!(
            cpu.wfis, 0,
            "host service must not sleep awaiting an unrelated interrupt"
        );
        assert!(task.linux.has_pending_host_work());
    }));
    crate::host_globals_tests::with_test_zone(zone, || {
        assert!(
            super::next_runnable(&scheduler, &mut backend, &destination, &kick)
                .unwrap_or_else(|_| panic!("idle entry must succeed"))
                .is_none()
        );
        assert!(
            scheduler.try_take(&origin).unwrap().is_none(),
            "old CPU cannot claim outside the new mask"
        );
        let served = super::next_runnable(&scheduler, &mut backend, &destination, &kick)
            .unwrap_or_else(|_| panic!("returned service must be claimable"))
            .unwrap();
        assert_eq!(served.thread_key(), context.thread().key());
        assert_eq!(served.guest_cpu(), GuestCpuId::new(0));
        assert_eq!(
            served
                .lease()
                .blocked_continuation()
                .unwrap()
                .ready_event()
                .unwrap(),
            carrick_kernel::kernel::continuation::ContinuationEvent::Ready
        );
        scheduler.settle_exited(served).unwrap();
        for _ in 0..3 {
            carrick_kernel::el1_zone::come_back_to_slot(donor, 7);
            carrick_kernel::el1_zone::step_away_from_slot(donor, 7).expect("step away");
        }
        assert_eq!(
            captured.lock().len(),
            1,
            "the serviced incarnation is captured once"
        );
        assert_eq!(scheduler.queued_len(), 0);
    });
}

/// kernel.scheduler.runnable-progress: the in-ring owner's root exit can
/// cross on an executor waiting in the guest scheduler, with no host task
/// loaded there and the exiting address space still installed on its slot
/// (the crossing abandons EL1's stack, so EL1 never leaves that space). That
/// executor must hand the terminal to the exiting thread's parked host
/// thread and keep serving; dying left it parked and the run's result
/// waiter unpublished forever (the
/// `el1_thread_lifecycle_mask_storm_exactly_once` hang under #1044). The
/// owner then installs the same MM on that same slot to run the terminal:
/// a slot that still recorded the space with no host owner refused it
/// (`SlotWordWithoutOwner`, a `kernel::terminal_settlement` fatal).
///
/// Two live processes share that MM: a vfork child before exec. The
/// terminal is the exiting thread's process's alone; selecting by MM handed
/// the child the parent's status (a second process terminal) and woke it.
#[test]
fn serial_host_idle_vcpu_root_exit_hands_its_slot_and_terminal_to_the_exact_owner() {
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, root) = bootstrap(19_795);
    root.thread().set_affinity(CpuAffinity::all(1));
    let child = vfork_child(&kernel, &root, 19_798);
    child.thread().set_affinity(CpuAffinity::all(1));
    assert_eq!(
        child.shared().mm().id(),
        root.shared().mm().id(),
        "the vfork child shares the exiting MM"
    );
    assert_ne!(child.task().key(), root.task().key());
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = WorkerKick::new(Arc::new(ReceiptLog::default()));
    let idle = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    // Both processes park on the host.
    let _root_authority = enqueue_root(&scheduler, &root, publish(&root, 1095));
    scheduler
        .settle_blocked(scheduler.take(&idle).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let _child_authority = enqueue_root(&scheduler, &child, publish(&child, 1098));
    scheduler
        .settle_blocked(scheduler.take(&idle).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let slot = carrick_el1_abi::SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    let mm_id = root.shared().mm().id();
    // EL1 installed the exiting space on the idle vCPU, then crossed.
    zone.occupancy
        .install(
            carrick_sched_core::ExecutionSlot::zone(slot),
            mm_id.address_space(),
        )
        .unwrap();
    let status = carrick_sched_core::process::TerminationStatus::signaled(11, true);
    let factory = FakeFactory {
        idle_root_exit: Some(Arc::new(parking_lot::Mutex::new(Some((
            status,
            exit_binding(&root),
        ))))),
        ..FakeFactory::default()
    };
    let mut backend = factory.create(&idle).unwrap();
    backend.idle_slot = Some(slot);
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = super::next_runnable(&scheduler, &mut backend, &idle, &kick);
        assert!(
            matches!(next, Ok(None)),
            "the idle executor survives the crossing and keeps serving: {:?}",
            next.as_ref().err().map(|_| "fatal")
        );
        assert!(
            matches!(
                root.thread().execution_state(),
                ThreadExecutionState::Runnable { .. }
            ),
            "the exiting thread is woken to take its terminal"
        );
        assert!(
            matches!(
                child.thread().execution_state(),
                ThreadExecutionState::Blocked { .. }
            ),
            "the vfork child sharing the MM is not woken"
        );
        // The owner's terminal quantum installs its MM on this same slot.
        let registry: Arc<dyn carrick_hal::VcpuRegistry> =
            Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let occupancy = carrick_kernel::kernel::MmOccupancy::install_registered_for_test(
            carrick_sched_core::ExecutionSlot::zone(slot),
            mm_id,
            root.shared().mm().pt_quiesce(),
            registry,
            ThreadId::synthetic_for_tests(19_795),
        );
        assert!(
            occupancy.is_ok(),
            "the terminal owner installs on the crossing's slot: {:?}",
            occupancy.as_ref().err()
        );
        drop(occupancy);
        assert_eq!(
            zone.installed_space(slot),
            0,
            "the crossing's slot no longer names the exiting space"
        );
    });
    let child_key = child.thread().key();
    assert!(
        !child.task().native_root_exit_pending_for(child_key),
        "the vfork child's process owes no terminal"
    );
    assert_eq!(child.task().take_native_root_exit_for(child_key), None);
    assert_eq!(
        root.task().take_native_root_exit_for(child_key),
        None,
        "only the exact exiting thread takes the terminal"
    );
    let root_key = root.thread().key();
    assert_eq!(
        root.task().take_native_root_exit_for(root_key),
        Some(status),
        "the exiting thread's task carries the authenticated status"
    );
    assert_eq!(
        root.task().take_native_root_exit_for(root_key),
        None,
        "the process crosses its terminal once"
    );
}

/// A member woken to take an idle-vCPU root exit had its zone record retired
/// by that crossing (the in-ring owner ran it). Loading it must not restore
/// the retired zone residency: that load reports the continuation missing,
/// the neutral verdict settles the member exited without a quantum, and the
/// process terminal is left with no owner (captured live under #1044:
/// Claimed then SettledExited, never Loaded).
#[test]
fn serial_host_root_exit_member_loads_without_its_retired_zone_residency() {
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, CarrierWaitService, ContinuationCapture, RestartClass, ZoneWait,
    };
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, root) = bootstrap(19_796);
    root.thread().set_affinity(CpuAffinity::all(1));
    let member = sibling(&kernel, &root, 19_797);
    let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
    let service = CarrierWaitService::new(scheduler.clone());
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let authority = enqueue_root(&scheduler, &member, publish(&member, 23));
    let running = scheduler.take(&executor).unwrap();
    let key = member.thread().key();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm: member.shared().mm().id().raw(),
            file_table: member.resources().files().id().raw(),
            generation: running.generation().raw(),
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let sequence = zone.next_seq(id);
    zone.publish_park(id, sequence);
    let record = zone.record_ref(id);
    member.thread().control_slot().bind_zone_record(record);
    let continuation = BlockedContinuation::from_zone_park(
        ContinuationCapture::from_lease(
            &member,
            running.lease(),
            SyscallRequest::new(98, SyscallArgs([0; 6])),
            RestartClass::Never,
        )
        .unwrap(),
        ZoneWait::new(zone.mint_host_zone_park(record).unwrap(), sequence),
        None,
    );
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).unwrap();
    scheduler
        .settle_blocked_continuation(running, continuation, registration)
        .unwrap();
    scheduler.unregister_executor(&executor).unwrap();
    let binding = FakeBinding::new(23, [Step::Exit]);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(23),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    let factory = Arc::new(FakeFactory::default());
    factory.install(&member, binding.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.zone_load.lock() = Some(ZoneLoad {
        zone,
        entered: entered_tx,
        resume: resume_rx,
    });
    // The in-ring owner ran this record and crossed the root exit: the
    // record is retired, the member is still a live host thread, and the
    // idle executor published the terminal and control-woke it.
    zone.free_record(id);
    assert!(zone.live(record).is_none());
    assert!(member.exact_thread_is_live());
    // A second thread of the same task, parked with its own live zone
    // residency, is woken too (as a terminal drain would): it is not the
    // owner, so its residency is never cleared and it never takes the exit.
    let other = sibling(&kernel, &root, 19_799);
    let other_authority = enqueue_root(&scheduler, &other, publish(&other, 29));
    let other_running = scheduler
        .take(
            &scheduler
                .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(other_running.thread_key(), other.thread().key());
    scheduler
        .settle_blocked(other_running, BlockedReason::HostWait)
        .unwrap();
    let other_binding = FakeBinding::new(29, [Step::Exit]);
    other_binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(29),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    factory.install(&other, other_binding.clone());
    let status = carrick_sched_core::process::TerminationStatus::exited(3);
    assert_eq!(
        kernel.publish_idle_root_exit(exit_binding(&member), status),
        Ok(key)
    );
    let other_key = other.thread().key();
    assert!(!member.task().native_root_exit_pending_for(other_key));
    scheduler.wake_control(key).unwrap();
    scheduler.wake_control(other_key).unwrap();
    let pool = start_pool(scheduler, Arc::clone(&factory), 1);
    let entered = entered_rx.recv_timeout(Duration::from_secs(5));
    let _ = resume_tx.send(());
    drop((authority, other_authority));
    let report = pool.shutdown();
    assert!(entered.is_ok(), "the woken member reaches its load");
    assert!(
        other_binding.cpu_residency().is_some(),
        "a thread that is not the owner keeps its zone residency"
    );
    assert_eq!(member.task().take_native_root_exit_for(other_key), None);
    let ran = factory.events.lock().iter().any(|event| {
        event.kind == BackendEventKind::Run && event.task.is_some_and(|(t, _)| t == key)
    });
    assert!(
        ran,
        "the member runs a quantum to take its terminal (no retired zone restore)"
    );
    report.expect("the member's terminal leaves a clean pool shutdown");
    assert!(
        member.task().native_root_exit_pending_for(key),
        "the fake binding does not consume the status; production takes it at loop top"
    );
}

/// A native terminal park refused by a pending host request must retain its
/// owner, publish the original group status and leave no worker shutdown error.
#[test]
fn native_exit_group_host_request_shuts_down_pool_cleanly() {
    use carrick_el1_linux::native_process_runtime::host_test_support::terminal_park_tests;
    let (kernel, _root) = bootstrap(19_741);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let (status_tx, status_rx) = std::sync::mpsc::channel();
    let entry: NativeTerminalIdleEntry = Box::new(move || {
        let result = terminal_park_tests::run_with_idle_slot();
        status_tx
            .send(
                result
                    .as_ref()
                    .map(|outcome| outcome.status)
                    .map_err(|failure| failure.cause.reason),
            )
            .unwrap();
        result
            .map(|outcome| (outcome.slot, outcome.current, outcome.installed))
            .map_err(|failure| {
                // The VM-free backend substitutes physical entry only. Exercise
                // the production wire codec and one-shot carrier consumer using
                // the execution binding retained by the actual failed native entry.
                let record =
                    carrick_core_abi::NativeRunFailure::new(failure.binding, failure.cause);
                let (cause, crossings) = carrick_core_abi::NativeRunFailureConsumer::default()
                    .consume(&record, failure.binding)
                    .unwrap();
                TrapError::NativeRunFailure {
                    reason: cause.reason.as_str(),
                    site: cause.site,
                    crossings,
                }
            })
    });
    let factory = Arc::new(FakeFactory {
        native_terminal_entry: Some(Arc::new(parking_lot::Mutex::new(Some(entry)))),
        ..FakeFactory::default()
    });
    let pool = start_pool(scheduler, Arc::clone(&factory), 1);
    let status = status_rx.recv_timeout(Duration::from_secs(5));
    // Join before asserting the observation so both red and green runs reap
    // every physical executor and preserve the actual worker outcome.
    let shutdown = pool.shutdown();
    let report = shutdown.expect("native exit_group must leave a clean pool shutdown");
    assert_eq!(
        status.unwrap().unwrap(),
        carrick_personality_linux::lifecycle::LinuxWaitStatus::exited(0)
    );
    assert_eq!(report.created(), report.destroyed());
    assert_eq!(report.created(), report.joined());
    assert!(
        factory.bindings.lock().is_empty(),
        "native members have no host task binding"
    );
}

/// kernel.scheduler.runnable-progress: more native waits than the default
/// host pool has workers must leave capacity for another native child.
#[test]
fn native_service_waits_do_not_exhaust_the_default_executor_pool() {
    use carrick_el1_linux::native_process_runtime::host_test_support::NativeServiceCapacityFixture;
    let (kernel, _root) = bootstrap(19_740);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let config = ExecutorPoolConfig {
        bound_workers: super::pool::bound_executors_from_value(1, None),
        spare_executors: super::pool::spare_executors_from_value(1, None),
        vcpu_ceiling: 8,
        reserve: 1,
    };
    let workers = config.executor_count().unwrap();
    assert_eq!(workers, 3);
    let children = workers + 1;
    let native = Arc::new(parking_lot::Mutex::new(NativeServiceCapacityFixture::new(
        children,
    )));
    let (progress_tx, progress_rx) = std::sync::mpsc::channel();
    let factory = Arc::new(FakeFactory {
        native_services: Some(Arc::clone(&native)),
        native_progress: Some(progress_tx),
        ..FakeFactory::default()
    });
    let pool = ExecutorPool::start(
        config,
        scheduler,
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .unwrap();
    let progressed: Result<BTreeSet<_>, _> = (0..children)
        .map(|_| progress_rx.recv_timeout(Duration::from_secs(5)))
        .collect();
    // Always release/join the pool before asserting the bounded observation.
    let report = pool.shutdown().unwrap();
    assert_eq!(
        progressed,
        Ok((1..=children).collect()),
        "all children must park before any ACK"
    );
    assert_eq!(native.lock().outstanding(), children);
    assert!(
        factory.bindings.lock().is_empty(),
        "no host child task adoption"
    );
    assert_eq!(report.created(), workers);
    assert_eq!(report.destroyed(), workers);
    assert_eq!(report.joined(), workers);
    native.lock().acknowledge_and_retire();
}

/// #2532 round 4: contended `ServiceNotice` waits must release execution
/// capacity just like ordinary native-service waits, never exhausting the
/// default executor pool when the first child's notice remains unconsumed.
#[test]
fn native_service_notice_contention_does_not_exhaust_the_default_executor_pool() {
    use carrick_el1_linux::native_process_runtime::host_test_support::NativeServiceCapacityFixture;
    let (kernel, _root) = bootstrap(19_741);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let config = ExecutorPoolConfig {
        bound_workers: super::pool::bound_executors_from_value(1, None),
        spare_executors: super::pool::spare_executors_from_value(1, None),
        vcpu_ceiling: 8,
        reserve: 1,
    };
    let workers = config.executor_count().unwrap();
    assert_eq!(workers, 3);
    let children = workers + 1;
    let native = Arc::new(parking_lot::Mutex::new(
        NativeServiceCapacityFixture::new_with_held_notice(children),
    ));
    let (progress_tx, progress_rx) = std::sync::mpsc::channel();
    let factory = Arc::new(FakeFactory {
        native_services: Some(Arc::clone(&native)),
        native_progress: Some(progress_tx),
        ..FakeFactory::default()
    });
    let pool = ExecutorPool::start(
        config,
        scheduler,
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
    )
    .unwrap();
    let progressed: Result<BTreeSet<_>, _> = (0..children)
        .map(|_| progress_rx.recv_timeout(Duration::from_secs(5)))
        .collect();
    let report = pool.shutdown().unwrap();
    assert_eq!(
        progressed,
        Ok((1..=children).collect()),
        "all contended children must park before the first notice is consumed"
    );
    assert_eq!(native.lock().outstanding(), children);
    assert!(
        factory.bindings.lock().is_empty(),
        "no host child task adoption"
    );
    assert_eq!(report.created(), workers);
    assert_eq!(report.destroyed(), workers);
    assert_eq!(report.joined(), workers);
    native.lock().acknowledge_contended_and_retire();
}

/// #900: the pool's shutdown kick reaches a worker waiting in the guest's
/// scheduler as durable host work on its zone slot, not a bare hardware
/// kick. The guest scheduler may be running a native thread at EL0 on that
/// vCPU; a bare kick carries nothing that makes it leave for the executor,
/// and the pool's join would then wait forever.
#[test]
fn serial_host_shutdown_kick_publishes_host_work_to_a_guest_idle_worker() {
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let slot = carrick_el1_abi::SlotId::from_index(2).unwrap();
    let idle_kick = WorkerKick::new(Arc::new(ReceiptLog::default()));
    let busy_kick = WorkerKick::new(Arc::new(ReceiptLog::default()));
    let busy_slot = carrick_el1_abi::SlotId::from_index(3).unwrap();

    let idle_wait = idle_kick.enter_guest_idle(super::GuestIdleTarget::Zone(slot));
    idle_kick.interrupt_for_shutdown();
    busy_kick.interrupt_for_shutdown();
    drop(idle_wait);

    assert!(idle_kick.is_shutdown_interrupted());
    assert!(
        carrick_el1_abi::peek_pending_host_work(slot),
        "the shutdown kick reached a guest-idle worker without host work"
    );
    assert!(
        !carrick_el1_abi::peek_pending_host_work(busy_slot),
        "a worker not waiting in the guest gets no zone host work"
    );
    drop(region);
}

#[test]
fn shutdown_latch_survives_consumed_reschedule_request() {
    let kick = WorkerKick::new(Arc::new(ReceiptLog::default()));
    kick.interrupt_for_shutdown();
    // A reschedule request is consumable; carrier shutdown is not.
    kick.need_resched.store(false, Ordering::Release);
    assert!(
        kick.is_shutdown_interrupted(),
        "shutdown must remain latched"
    );
}

#[test]
fn shutdown_entry_latch_is_sticky_and_scoped_across_two_live_executors() {
    struct CountKick(Arc<AtomicUsize>);
    impl carrick_hal::VcpuKick for CountKick {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl Clone for CountKick {
        fn clone(&self) -> Self {
            Self(Arc::clone(&self.0))
        }
    }
    let mut workers = Vec::new();
    for _ in 0..2 {
        let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
        let count = Arc::new(AtomicUsize::new(0));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (enter_tx, enter_rx) = std::sync::mpsc::channel();
        let (entry_tx, entry_rx) = std::sync::mpsc::channel();
        let (leave_tx, leave_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker_kick = Arc::clone(&kick);
        let worker_count = Arc::clone(&count);
        let worker = thread::spawn(move || {
            assert!(
                worker_kick.publish_hardware(
                    super::ExactHardwareKick::new(
                        Box::new(CountKick(worker_count)),
                        1,
                        super::current_owner_thread_port(),
                    )
                    .unwrap()
                )
            );
            let _scope = carrick_hal::vcpu_run::ExecutorRunScope::install(Arc::clone(
                &worker_kick.run_state,
            ));
            ready_tx.send(()).unwrap();
            enter_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let entry = carrick_hal::vcpu_run::PhysicalRunEntry::current();
            entry_tx.send(entry.shutdown_requested()).unwrap();
            leave_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(entry);
            done_tx.send(worker_kick.is_shutdown_interrupted()).unwrap();
        });
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        workers.push((kick, count, enter_tx, entry_rx, leave_tx, done_rx, worker));
    }
    // The first kick is outside physical entry and must not be relied upon.
    workers[0].0.interrupt_for_shutdown();
    for worker in &workers {
        worker.2.send(()).unwrap();
    }
    let before = workers[0].3.recv_timeout(Duration::from_secs(2)).unwrap();
    let peer = workers[1].3.recv_timeout(Duration::from_secs(2)).unwrap();
    // Both threads are still alive; only the peer has a published active run.
    workers[1].0.interrupt_for_shutdown();
    let counts = [
        workers[0].1.load(Ordering::SeqCst),
        workers[1].1.load(Ordering::SeqCst),
    ];
    for worker in &workers {
        worker.4.send(()).unwrap();
    }
    for worker in workers {
        assert!(worker.5.recv_timeout(Duration::from_secs(2)).unwrap());
        worker.6.join().unwrap();
    }
    assert!(before, "pre-entry shutdown must be observed without a kick");
    assert!(
        !peer,
        "shutdown belongs to its executor, not the carrier thread population"
    );
    assert_eq!(counts, [0, 1], "kick only the published physical entry");
}

/// The sibling's exact host retirement wins while its executor holds a claim.
/// The process close has started but its leader and MM remain alive.
#[test]
fn group_close_retires_claimed_sibling_without_killing_executor() {
    claimed_sibling_zone_reload(true);
}

#[test]
fn missing_claimed_sibling_without_retirement_still_fails_closed() {
    claimed_sibling_zone_reload(false);
}

#[cfg(test)]
fn claimed_sibling_zone_reload(retired: bool) {
    use carrick_core::terminal::{Live, Process, TerminalCustody};
    let (kernel, root) = bootstrap(19_750);
    root.thread().set_affinity(carrick_hal::CpuAffinity::all(1));
    let sibling = sibling(&kernel, &root, 19_751);
    assert_eq!(root.task().threads().len(), 2);
    let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(17, [Step::Exit]);
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let key = sibling.thread().key();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm: sibling.shared().mm().id().raw(),
            file_table: sibling.resources().files().id().raw(),
            generation: sibling.task().key().serial.raw(),
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let record = zone.record_ref(id);
    sibling.thread().control_slot().bind_zone_record(record);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(17),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.zone_load.lock() = Some(ZoneLoad {
        zone,
        entered: entered_tx,
        resume: resume_rx,
    });
    factory.install(&sibling, binding.clone());
    let pool = start_pool(scheduler.clone(), factory.clone(), 1);
    let authority = enqueue_root(&scheduler, &sibling, publish(&sibling, 17));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!binding.address_space_is_retiring());
    let page = root.lifecycle_page();
    let _close = TerminalCustody::<Process, Live>::close_admission(&*page);
    if retired {
        kernel.exit_thread(&sibling, None).unwrap();
        let birth = carrick_kernel::kernel::objects::host_birth_identity(sibling.task().key(), key)
            .unwrap();
        page.publish_exact_host_retirement(sibling.thread().control_slot(), birth.retirement());
    }
    zone.free_record(id);
    assert!(zone.live(record).is_none());
    assert_eq!(root.task().threads().len(), if retired { 1 } else { 2 });
    resume_tx.send(()).unwrap();
    drop(authority);
    let shutdown = pool.shutdown();
    if !retired {
        let failure = shutdown.expect_err("record absence without retirement must kill the worker");
        assert_eq!(failure.retired_workers(), 1);
        return;
    }
    let report = shutdown.expect("retired sibling must leave a clean pool shutdown");
    assert_eq!(report.created(), report.joined());
    assert_eq!(report.created(), report.destroyed());
    assert_eq!(binding.progress.load(Ordering::SeqCst), 0);
    assert_eq!(
        binding.reaped_settlements.load(Ordering::SeqCst),
        1,
        "retired sibling must publish its existing losing-member result"
    );
}

#[test]
fn serial_host_retirement_cancels_zone_wait_before_queued_claim() {
    terminal_zone_wait_before_queued_claim(false, false, false);
}

/// #1071 reduction: production scheduler/continuation and zone materializer,
/// scripted hardware. This proves two bounded executor quanta, not execution
/// of HvpatchProductionPhase::ResumeZone or delivery of a physical WFI kick.
#[test]
fn serial_host_zone_park_wake_loads_on_second_executor_without_poke() {
    zone_park_wake_loads_on_second_executor(false);
}

/// kernel.scheduler.runnable-progress: publish real zone-held work in the
/// scan/enrollment gap. The scripted idle boundary records an attempted sleep
/// immediately, so RED is bounded and never rescued by a diagnostic poke.
#[test]
fn serial_host_zone_service_between_scan_and_idle_enrollment_is_claimed() {
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, a) = bootstrap(19_790);
    a.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &a, 19_791);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let destination = scheduler.register_executor(kick.clone()).unwrap();
    let origin = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 1073));
    scheduler
        .settle_blocked(scheduler.take(&origin).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let generation = publish(&a, 1074);
    let control = a.thread().control_slot();
    // SAFETY: this exact live control is mapped directly in the host fixture.
    unsafe {
        control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
            core::ptr::from_ref(control).expose_provenance() as u64,
        ));
    }
    let slot = carrick_el1_abi::SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    let factory = FakeFactory::default();
    let mut backend = factory.create(&destination).unwrap();
    backend.idle_slot = Some(slot);
    let slept = Arc::new(AtomicBool::new(false));
    let idle_slept = slept.clone();
    backend.idle_entry = Some(Box::new(move || {
        idle_slept.store(true, Ordering::Release);
    }));
    let publisher = scheduler.clone();
    let publish_origin = origin.clone();
    let key = a.thread().key();
    kick.install_before_guest_idle(move || {
        assert_eq!(
            zone.slot(slot).queued(),
            0,
            "pre-scan saw an empty zone queue"
        );
        publisher.make_runnable(key).unwrap();
        assert_eq!(
            zone.slot(slot).queued(),
            1,
            "real scheduler publication is zone-held"
        );
        assert!(
            publisher.try_take(&publish_origin).unwrap().is_none(),
            "host queue cannot find the zone-held row"
        );
    });
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = super::next_runnable(&scheduler, &mut backend, &destination, &kick)
            .unwrap_or_else(|_| panic!("next runnable"));
        assert!(
            !slept.load(Ordering::Acquire),
            "executor slept with a Service head published before enrollment"
        );
        let running = next.expect("post-enrollment probe claims zone service without another poke");
        assert_eq!(running.thread_key(), a.thread().key());
        assert_eq!(running.generation(), generation);
        assert_eq!(zone.slot(slot).queued(), 0);
        assert!(matches!(
            partner.thread().execution_state(),
            ThreadExecutionState::Blocked {
                reason: BlockedReason::HostWait,
                ..
            }
        ));
        scheduler.settle_exited(running).unwrap();
    });
    backend.destroy().unwrap();
    scheduler.unregister_executor(&destination).unwrap();
    scheduler.unregister_executor(&origin).unwrap();
    drop(partner_authority);
}

#[test]
fn serial_host_zone_handback_between_scan_and_idle_enrollment_is_claimed() {
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, CarrierWaitService, ContinuationCapture, RestartClass, ZoneWait,
    };
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, a) = bootstrap(19_792);
    a.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &a, 19_793);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let service = CarrierWaitService::new(scheduler.clone());
    let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let destination = scheduler.register_executor(kick.clone()).unwrap();
    let origin = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 1075));
    scheduler
        .settle_blocked(scheduler.take(&origin).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let authority = enqueue_root(&scheduler, &a, publish(&a, 1076));
    let running = scheduler.take(&origin).unwrap();
    let generation = running.generation();
    let key = a.thread().key();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm: a.shared().mm().id().raw(),
            file_table: a.resources().files().id().raw(),
            generation: generation.raw(),
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let sequence = zone.next_seq(id);
    zone.publish_park(id, sequence);
    let reference = zone.record_ref(id);
    a.thread().control_slot().bind_zone_record(reference);
    let continuation = BlockedContinuation::from_zone_park(
        ContinuationCapture::from_lease(
            &a,
            running.lease(),
            SyscallRequest::new(98, SyscallArgs([0; 6])),
            RestartClass::Never,
        )
        .unwrap(),
        ZoneWait::new(zone.mint_host_zone_park(reference).unwrap(), sequence),
        None,
    );
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).unwrap();
    scheduler
        .settle_blocked_continuation(running, continuation, registration)
        .unwrap();
    let slot = carrick_el1_abi::SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    let factory = FakeFactory::default();
    let mut backend = factory.create(&destination).unwrap();
    backend.idle_slot = Some(slot);
    let slept = Arc::new(AtomicBool::new(false));
    let idle_slept = slept.clone();
    backend.idle_entry = Some(Box::new(move || {
        idle_slept.store(true, Ordering::Release);
    }));
    let publisher = scheduler.clone();
    let publish_origin = origin.clone();
    let mm = a.shared().mm().id().raw();
    kick.install_before_guest_idle(move || {
        assert_eq!(
            zone.slot(slot).queued(),
            0,
            "pre-scan saw an empty zone queue"
        );
        let here = carrick_sched_core::ExecutionSlot::zone(slot);
        assert_eq!(
            carrick_kernel::el1_zone::claim(reference, None, carrick_el1_abi::Handback::Woken),
            carrick_el1_abi::HostClaim::Claimed
        );
        zone.publish_slot(slot, mm, Some(0), 0, &carrick_sched_core::OwedPasses::new());
        assert!(zone.occupancy.replace(here, 0, mm));
        zone.enter_guest(slot);
        assert_eq!(
            zone.place_from_host(id, &carrick_sched_core::OwedPasses::new()),
            Some(carrick_el1_abi::HostPlacement {
                slot,
                resched: true,
            })
        );
        zone.leave_guest(
            slot,
            &carrick_kernel::el1_zone::HostLockWait,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.occupancy.vacate_any(here);
        let _ = zone.take_resched(slot);
        zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
        assert_eq!(
            zone.slot(slot).queued(),
            1,
            "woken zone record is queued on slot"
        );
        assert!(
            publisher.try_take(&publish_origin).unwrap().is_none(),
            "host queue cannot find un-adopted zone handback"
        );
    });
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = super::next_runnable(&scheduler, &mut backend, &destination, &kick)
            .unwrap_or_else(|_| panic!("next runnable"));
        assert!(
            !slept.load(Ordering::Acquire),
            "executor slept with a zone handback published before enrollment"
        );
        let running =
            next.expect("post-enrollment probe adopts zone handback without another poke");
        assert_eq!(running.thread_key(), a.thread().key());
        assert!(running.generation() > generation);
        assert_eq!(zone.slot(slot).queued(), 0);
        scheduler.settle_exited(running).unwrap();
    });
    backend.destroy().unwrap();
    scheduler.unregister_executor(&destination).unwrap();
    scheduler.unregister_executor(&origin).unwrap();
    drop((authority, partner_authority));
}

#[test]
fn serial_host_zone_park_wake_between_switch_out_and_save_reaches_next_boundary() {
    zone_park_wake_loads_on_second_executor(true);
}

fn zone_park_wake_loads_on_second_executor(wake_before_save: bool) {
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, CarrierWaitService, ContinuationCapture, RestartClass, ZoneWait,
    };
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, a) = bootstrap(19_780);
    a.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &a, 19_781);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let service = CarrierWaitService::new(scheduler.clone());
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(1071, [Step::Block, Step::Yield]);
    factory.install(&a, binding.clone());
    let registrations = std::array::from_fn::<_, 2, _>(|_| {
        scheduler
            .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
            .unwrap()
    });
    let mut executors = registrations
        .iter()
        .map(|r| factory.create(r).unwrap())
        .collect::<Vec<_>>();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 1072));
    scheduler
        .settle_blocked(
            scheduler.take(&registrations[1]).unwrap(),
            BlockedReason::HostWait,
        )
        .unwrap();
    let authority = enqueue_root(&scheduler, &a, publish(&a, 1071));
    let mut record = None;
    for index in 0..2 {
        let mut running = scheduler
            .take(&registrations[index])
            .expect("A claimed without external poke");
        assert_eq!(running.thread().key(), a.thread().key());
        let lease = running.take_lease();
        let mut load_observer = None;
        if index == 0 {
            let key = a.thread().key();
            let id = zone
                .alloc_record(carrick_el1_abi::ThreadIdentity {
                    tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                    serial: key.serial.raw(),
                    mm: a.shared().mm().id().raw(),
                    file_table: a.resources().files().id().raw(),
                    generation: running.generation().raw(),
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let sequence = zone.next_seq(id);
            zone.publish_park(id, sequence);
            let reference = zone.record_ref(id);
            a.thread().control_slot().bind_zone_record(reference);
            binding.block_with_continuation(BlockedContinuation::from_zone_park(
                ContinuationCapture::from_lease(
                    &a,
                    &lease,
                    SyscallRequest::new(98, SyscallArgs([0; 6])),
                    RestartClass::Never,
                )
                .unwrap(),
                ZoneWait::new(zone.mint_host_zone_park(reference).unwrap(), sequence),
                None,
            ));
            record = Some(reference);
        } else {
            // The scripted backend's save retains hardware residency, so
            // supply the zone snapshot that the real zone-park path saves.
            binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
                base: test_guest_cpu_state(1071),
                record: record.unwrap(),
                origin: super::residency::ZoneResumeOrigin::GuestRecord,
            });
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            resume_tx.send(()).unwrap(); // no coordinator kick during load
            *binding.zone_load.lock() = Some(ZoneLoad {
                zone,
                entered: entered_tx,
                resume: resume_rx,
            });
            load_observer = Some(entered_rx);
        }
        let task = RunnableTask {
            thread: a.thread().key(),
            generation: running.generation(),
            lease: &lease,
            binding: binding.clone(),
        };
        executors[index].load(&task).expect("Loaded");
        if let Some(observer) = load_observer {
            observer.try_recv().expect("zone materializer reached");
        }
        drop(task);
        let publish_descendant = |_, _| Ok(());
        let mut submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &publish_descendant,
            current: None,
            authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
            exec_replacement: None,
        };
        let exit = executors[index]
            .run_until_boundary(&AtomicBool::new(false), &mut submission)
            .unwrap();
        running
            .restore_lease(submission.take_execution_lease().unwrap())
            .unwrap();
        scheduler.begin_switch_out(&running).unwrap();
        if index == 0 && wake_before_save {
            assert!(matches!(
                a.thread().execution_state(),
                ThreadExecutionState::SwitchingOut {
                    wake_pending: false,
                    ..
                }
            ));
            // tp-1 reduction: the blocked boundary has been read, but the
            // backend has not saved yet. A wake must survive switch-out,
            // registration enrollment and blocked-continuation settlement.
            assert_eq!(
                carrick_kernel::el1_zone::claim(
                    record.unwrap(),
                    None,
                    carrick_el1_abi::Handback::Woken
                ),
                carrick_el1_abi::HostClaim::Claimed
            );
            scheduler.wake(a.thread().key()).unwrap();
            assert!(matches!(
                a.thread().execution_state(),
                ThreadExecutionState::SwitchingOut {
                    wake_pending: true,
                    ..
                }
            ));
        }
        let saved = executors[index].save(running.take_lease()).unwrap();
        running.restore_lease(saved.into_lease()).unwrap();
        if index == 0 {
            let ExecutorExit::BlockedContinuation { continuation, .. } = exit else {
                panic!("zone park boundary")
            };
            let mut registration = service.prepare_registration(&continuation);
            service.enroll(&mut registration).unwrap();
            scheduler
                .settle_blocked_continuation(running, *continuation, registration)
                .unwrap();
            if wake_before_save {
                assert!(
                    matches!(
                        a.thread().execution_state(),
                        ThreadExecutionState::Runnable { .. }
                    ),
                    "pre-save wake survives settlement"
                );
            } else {
                assert!(matches!(
                    a.thread().execution_state(),
                    ThreadExecutionState::Blocked {
                        continuation: Some(_),
                        ..
                    }
                ));
                scheduler.wake_control(a.thread().key()).unwrap();
            }
        } else {
            assert!(
                matches!(exit, ExecutorExit::Yielded),
                "next boundary in exactly one scripted step"
            );
            scheduler.settle_exited(running).unwrap();
        }
        assert!(matches!(
            partner.thread().execution_state(),
            ThreadExecutionState::Blocked {
                reason: BlockedReason::HostWait,
                ..
            }
        ));
    }
    assert_eq!(binding.progress.load(Ordering::Acquire), 2);
    for executor in executors {
        executor.destroy().unwrap();
    }
    for registration in &registrations {
        scheduler.unregister_executor(registration).unwrap();
    }
    drop((authority, partner_authority));
}

#[test]
fn serial_host_process_exit_cancels_zone_wait_before_queued_claim() {
    terminal_zone_wait_before_queued_claim(true, false, false);
}

#[test]
fn serial_host_shutdown_request_preserves_zone_wait_until_terminal_admission() {
    terminal_zone_wait_before_queued_claim(false, true, false);
}

#[test]
fn serial_host_process_exit_retires_abi_born_sibling_before_direct_load() {
    terminal_zone_wait_before_queued_claim(true, false, true);
}

fn terminal_zone_wait_before_queued_claim(
    process_exit: bool,
    shutdown_request: bool,
    abi_born: bool,
) {
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, CarrierWaitService, ContinuationCapture, RestartClass, ZoneWait,
    };
    struct Region(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
    let region = Region(carrick_test_support::TestEl1Region::zeroed());
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.0.as_ptr());
    let zone = carrick_el1_abi::zone_tables().unwrap();
    let (kernel, root) = bootstrap(19_760);
    root.thread().set_affinity(CpuAffinity::all(1));
    let sibling = if abi_born {
        abi_born_sibling(&kernel, &root)
    } else {
        sibling(&kernel, &root, 19_761)
    };
    assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
    let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
    let service = CarrierWaitService::new(scheduler.clone());
    let executor = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let authority = enqueue_root(&scheduler, &sibling, publish(&sibling, 17));
    let running = scheduler.take(&executor).unwrap();
    let key = sibling.thread().key();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm: sibling.shared().mm().id().raw(),
            file_table: sibling.resources().files().id().raw(),
            generation: running.generation().raw(),
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let sequence = zone.next_seq(id);
    zone.publish_park(id, sequence);
    let record = zone.record_ref(id);
    sibling.thread().control_slot().bind_zone_record(record);
    let continuation = BlockedContinuation::from_zone_park(
        ContinuationCapture::from_lease(
            &sibling,
            running.lease(),
            SyscallRequest::new(98, SyscallArgs([0; 6])),
            RestartClass::Never,
        )
        .unwrap(),
        ZoneWait::new(zone.mint_host_zone_park(record).unwrap(), sequence),
        None,
    );
    let mut registration = service.prepare_registration(&continuation);
    service.enroll(&mut registration).unwrap();
    scheduler
        .settle_blocked_continuation(running, continuation, registration)
        .unwrap();
    scheduler.wake_control(key).unwrap();
    assert!(matches!(
        sibling.thread().execution_state(),
        ThreadExecutionState::Runnable { .. }
    ));
    scheduler.unregister_executor(&executor).unwrap();
    let binding = FakeBinding::new(17, [Step::Exit]);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(17),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    let factory = Arc::new(FakeFactory::default());
    factory.install(&sibling, binding.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.zone_load.lock() = Some(ZoneLoad {
        zone,
        entered: entered_tx,
        resume: resume_rx,
    });
    // Real graph retirement drops the still-kernel-owned continuation; its
    // ZoneWait destructor claims and frees the record. No manual free or
    // host retirement receipt substitutes for this window.
    if shutdown_request {
        assert_eq!(
            kernel.request_container_shutdown(root.task().container().id()),
            1
        );
        assert!(
            zone.live(record).is_some(),
            "shutdown request cannot consume a live member's saved context"
        );
    }
    if process_exit {
        kernel
            .exit_task(
                root.task().key().id,
                carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
                None,
            )
            .unwrap();
    } else {
        kernel.exit_thread(&sibling, None).unwrap();
    }
    assert!(zone.live(record).is_none());
    assert!(sibling.thread().control_slot().host_retirement().is_none());
    assert!(!binding.address_space_is_retiring());
    let pool = start_pool(scheduler, factory, 1);
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    resume_tx.send(()).unwrap();
    drop(authority);
    let report = pool
        .shutdown()
        .expect("terminal cancellation must not kill DirectLoad worker");
    assert_eq!(report.created(), report.joined());
    assert_eq!(report.created(), report.destroyed());
    assert_eq!(binding.progress.load(Ordering::SeqCst), 0);
    assert_eq!(binding.reaped_settlements.load(Ordering::SeqCst), 1);
    if process_exit {
        assert!(
            kernel
                .context(root.task().key().id, root.thread().key().tid)
                .is_err()
        );
    } else {
        assert!(root.exact_thread_is_live());
    }
}

/// A DirectLoad overlaps the cancelled_on_slot release seam. The native
/// owner consumes membership and frees the record; only the host job can
/// withdraw runtime registration and return its exact retirement receipt.
#[test]
fn serial_host_missing_terminal_continuation_finishes_exit_owner() {
    use crate::vcpu_loop::{binding, continuation, tests::*, *};
    use carrick_core::terminal::{
        HostMemberObservation, Live, Process, RetirementVerdict, TerminalCustody,
    };
    use carrick_el1_abi::Lifecycle;
    use carrick_guest_arch::{AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa};
    use carrick_sched_core::{SlotId, process::TerminationStatus};
    use std::num::NonZeroU64;

    let (kernel, root) = bootstrap(19_770);
    root.thread().set_affinity(CpuAffinity::all(1));
    let sibling = sibling(&kernel, &root, 19_771);
    let tid = ThreadId::synthetic_for_tests(19_771);
    let registry = Arc::new(ThreadRegistry::new(ThreadId::synthetic_for_tests(19_770)));
    registry.register_child_with_tid(tid, 0);
    let runtime_kernel = Arc::new(KernelState::new(
        SyscallDispatcher::new(),
        Arc::new(EndpointTestSignalPump),
        Arc::new(EndpointTestSignalArrival),
        None,
        None,
    ));
    let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
        registry.clone(),
        Arc::new(FutexTable::new()),
        Arc::new(NoopPlatformFutex),
        Arc::new(|_| Arc::new(NoopPlatformFutex)),
        runtime_kernel.process_fork_barrier.clone(),
        runtime_kernel.crash_capture.clone(),
        Some(Arc::clone(sibling.thread())),
        None,
        sibling.thread().key().tid,
        runtime_kernel.fatal_signal.current_generation(),
        tid,
        Arc::new(parking_lot::Mutex::new(Vec::new())),
        Arc::new(carrick_hal::GenericVcpuRegistry::new()),
        carrick_hal::InGuestFlag::for_guest_thread(),
        1_000,
    );
    state.service_kernel_context = Some(sibling.retain_exact());
    let result = HvpatchLoopResult::pending();
    let completion = continuation::LogicalJobCompletion::pending();
    let production = binding::ProductionHvpatchLoopJob {
        kernel: runtime_kernel,
        state,
        phase: HvpatchProductionPhase::Resident,
        registration_wait: None,
        slot_wait: None,
        terminal_settlement: HvpatchExternalTerminalSettlement::new(
            result.clone(),
            completion.clone(),
        ),
        terminal_result: None,
        completion: completion.clone(),
        traps: 0,
        budget_floor: 0,
        seen_signal_progress: signal_progress_count(),
        last_signal_progress: Instant::now(),
        terminal_runtime: binding::PersistentTerminalRuntimeState::Resident,
        pending_terminal_retirement: None,
        pending_terminal_inventory: None,
        external_exec: None,
    };
    let quantum = Arc::new(continuation::HvpatchTaskQuantum::new(
        Box::new(binding::HvpatchLoopJob::production(
            production,
            binding::InjectedExecutionLeaseSlot::new(),
        )),
        completion.clone(),
    ));
    let real_binding = Arc::new(continuation::HvpatchTaskBinding::new(
        TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: sibling.shared().mm().id(),
            asid_generation: 1,
        },
        quantum,
        Box::new(()),
    ));
    let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(17, [Step::Exit]);
    *binding.terminal_delegate.lock() = Some(TerminalDelegate(real_binding));
    let page = root.lifecycle_page();
    let member = sibling.thread().control_slot();
    let task = Box::leak(Box::new(carrick_el1_abi::CurrentTask::new()));
    task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(sibling.thread().key().tid.raw()),
        carrick_el1_abi::SnapshotGeneration::UNISSUED,
        sibling.resources().files().id().raw(),
    );
    task.mm
        .key
        .store(sibling.shared().mm().id().raw(), Ordering::Release);
    task.mm
        .thread_generation
        .store(sibling.thread().key().serial.raw(), Ordering::Release);
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: the fixture retains aligned, zeroed ABI storage for the pool.
    let zone = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let mm = sibling.shared().mm().id().raw();
    let space = zone.spaces.publish_closed(mm, 0x10000, 0x10000).unwrap();
    zone.spaces.open(space);
    let slot = SlotId::new(0);
    zone.drive(slot, mm, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, mm, Some(1), 1, &carrick_sched_core::OwedPasses::new());
    zone.enter_guest(slot);
    zone.install_space(slot, sibling.shared().mm().id().raw())
        .unwrap();
    let key = sibling.thread().key();
    let id = zone
        .current_or_new(
            slot,
            carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: sibling.shared().mm().id().raw(),
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: page.page_address().raw() as u64,
                control_slot: member as *const _ as u64,
            },
        )
        .unwrap();
    assert!(
        zone.requeue_preempted(slot, id, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(id)
    );
    let record = zone.record_ref(id);
    member.bind_zone_record(record);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(17),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.zone_load.lock() = Some(ZoneLoad {
        zone,
        entered: entered_tx,
        resume: resume_rx,
    });
    factory.install(&sibling, binding.clone());
    let pool = start_pool(scheduler.clone(), factory, 1);
    let authority = enqueue_root(&scheduler, &sibling, publish(&sibling, 17));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
    let address = AddressContext {
        root: RootGpa::page_aligned(FrameGpa::new(0x10000)).unwrap(),
        mm: MmGeneration::new(NonZeroU64::new(mm).unwrap()),
        generation: ContextGeneration::new(NonZeroU64::new(1).unwrap()),
    };
    let closing = TerminalCustody::<Process, Live>::begin_exit(
        TerminalCustody::<Process, Live>::close_admission(&*page),
        root.task().key(),
        address,
        TerminationStatus::SUCCESS,
    )
    .unwrap();
    let birth = member.host_birth_identity().unwrap();
    let RetirementVerdict::CancelMembers { members, .. } =
        closing.cancel_members(vec![], vec![birth])
    else {
        panic!("closing owns cancellation");
    };
    let observe = || [HostMemberObservation::Adopted { birth, member }];
    assert!(
        closing
            .observe_members(&*page, &members, &[], &observe())
            .is_none()
    );
    member.request_host_exit();
    assert_eq!(
        carrick_el1_linux::aarch64_process::resume_unregistered_for_host_test(zone, task, slot, id,),
        carrick_el1_linux::sched::ResumeAction::Left,
    );
    assert!(zone.live(record).is_none());
    assert_eq!(page.live(), 0);
    assert!(member.host_retirement().is_none());
    resume_tx.send(()).unwrap();
    drop(authority);
    let report = pool
        .shutdown()
        .expect("terminal member must not kill executor");
    assert_eq!(report.created(), report.joined());
    assert_eq!(binding.progress.load(Ordering::SeqCst), 0);
    assert!(
        !registry.is_live(tid),
        "terminal DirectLoad must withdraw host runtime membership"
    );
    assert!(
        member
            .host_retirement()
            .is_some_and(|receipt| receipt.acknowledges(birth)),
        "terminal DirectLoad must publish exact host retirement"
    );
    let receipts = closing
        .observe_members(&*page, &members, &[], &observe())
        .expect("exit owner must observe member retirement");
    assert!(
        closing.settle(&*page, receipts).is_ok(),
        "exit owner must complete"
    );
    assert!(completion.is_finished());
    assert!(matches!(result.wait(), Ok(VcpuLoopOutcome::ThreadDone)));
    assert!(root.exact_thread_is_live());
}

/// Publish a real EL1 birth and let the ledger adopt its original control.
/// Unlike a host clone, reset_for_birth leaves the host-only birth words empty.
#[cfg(test)]
fn abi_born_sibling(kernel: &Arc<Kernel>, parent: &KernelContext) -> KernelContext {
    abi_born_sibling_adopting(kernel, parent, None)
}

/// First-entry adoption script: receives the executor's `before_publish`.
#[cfg(test)]
type BirthAdoptionScript = Arc<
    dyn Fn(
            ThreadKey,
            &carrick_el1_abi::ThreadCtx,
            &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String>
        + Send
        + Sync,
>;

#[cfg(test)]
fn abi_born_sibling_adopting(
    kernel: &Arc<Kernel>,
    parent: &KernelContext,
    adopt: Option<BirthAdoptionScript>,
) -> KernelContext {
    use carrick_kernel::kernel::thread_adoption::{
        ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
    };
    struct BirthCapacity(carrick_kernel::kernel::TaskKey, Option<BirthAdoptionScript>);
    impl std::fmt::Debug for BirthCapacity {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("BirthCapacity").field(&self.0).finish()
        }
    }
    impl ThreadBirthAdoptionFactory for BirthCapacity {
        fn executable_births(&self) -> bool {
            true
        }
        fn adopt_first_host_entry(
            &self,
            context: &KernelContext,
            _reservation: ThreadBirthAdoptionReservation,
            frame: &carrick_el1_abi::ThreadCtx,
            before_publish: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            match &self.1 {
                Some(script) => script(context.thread().key(), frame, before_publish),
                None => Err("execution lane has no born-thread adoption binding".into()),
            }
        }
        fn owner(&self) -> carrick_kernel::kernel::TaskKey {
            self.0
        }
        fn reserve(&self, thread: ThreadKey) -> Option<ThreadBirthAdoptionReservation> {
            Some(ThreadBirthAdoptionReservation::new(self.0, thread, ()))
        }
    }
    parent
        .task()
        .install_thread_adoption_factory(Arc::new(BirthCapacity(parent.task().key(), adopt)))
        .unwrap();
    abi_born_sibling_published(kernel, parent)
}

/// Publish a real EL1 birth on `parent`'s process, whose task already holds
/// its adoption factory: the factory reserves the birth's capacity, and the
/// ledger hands that reservation back at the first host entry.
#[cfg(test)]
pub(crate) fn abi_born_sibling_published(
    kernel: &Arc<Kernel>,
    parent: &KernelContext,
) -> KernelContext {
    use carrick_el1_abi::Lifecycle;
    // The first host clone replenishes executable ABI birth capacity. Hardware
    // adoption is scripted by FakeFactory; birth and graph publication are real.
    let bootstrap_sibling = sibling(kernel, parent, parent.thread().key().tid.raw() + 100);
    let controls = parent.thread().control_lease().birth_controls();
    let page = parent.lifecycle_page();
    let claim = page.claim_any().expect("reserved ABI birth");
    let entry = claim.entry();
    let identity = page.identity(entry).unwrap();
    let control = &controls.iter().find(|(key, _)| *key == entry).unwrap().1;
    control
        .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
        .unwrap();
    page.thread_born().unwrap();
    page.record_born(
        claim,
        carrick_el1_abi::BornRecord {
            caller_task: carrick_el1_abi::El1TaskId::from_linux_tid(
                parent.thread().key().tid.raw(),
            )
            .raw(),
            caller_serial: parent.thread().key().serial.raw(),
            clone_flags: (LinuxCloneFlags::THREAD
                | LinuxCloneFlags::SIGHAND
                | LinuxCloneFlags::VM
                | LinuxCloneFlags::FS
                | LinuxCloneFlags::FILES)
                .bits(),
            clear_child_tid: 0,
            blocked: carrick_el1_abi::BlockedMask(0),
        },
    )
    .unwrap();
    let tid = carrick_kernel::kernel::LinuxTid::from_abi_positive(identity.tid as i32).unwrap();
    let sibling = kernel.context(parent.task().key().id, tid).unwrap();
    assert_eq!(
        sibling.thread().control_lease().slot_address(),
        control.slot_address()
    );
    assert_eq!(sibling.thread().control_slot().host_birth_identity(), None);
    assert_eq!(sibling.thread().key().serial.raw(), identity.thread_serial);
    kernel.exit_thread(&bootstrap_sibling, None).unwrap();
    assert!(
        !bootstrap_sibling.exact_thread_is_live()
            && parent.exact_thread_is_live()
            && sibling.exact_thread_is_live()
    );
    sibling
}

/// Hold an ABI-born sibling's host load while its native terminal owner
/// releases the exact saved record. The leader stays live throughout.
#[test]
fn serial_host_group_close_retires_abi_born_sibling_during_direct_load() {
    claimed_abi_born_sibling_zone_reload(true);
}

#[test]
fn serial_host_missing_abi_born_sibling_without_terminal_intent_fails_closed() {
    claimed_abi_born_sibling_zone_reload(false);
}

#[cfg(test)]
fn claimed_abi_born_sibling_zone_reload(terminal: bool) {
    use carrick_core::terminal::{Live, Process, TerminalCustody, Thread, ThreadTerminalIdentity};
    let (kernel, root) = bootstrap(19_820);
    root.thread().set_affinity(CpuAffinity::all(1));
    let sibling = abi_born_sibling(&kernel, &root);
    assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
    let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
    let factory = Arc::new(FakeFactory::default());
    let binding = FakeBinding::new(17, [Step::Exit]);
    let region = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: the retained ABI-aligned region owns this zeroed zone.
    let zone = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let key = sibling.thread().key();
    let generation = publish(&sibling, 17);
    let mm = sibling.shared().mm().id().raw();
    let slot = carrick_sched_core::SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
    zone.enter_guest(slot);
    let space = zone.spaces.publish_closed(mm, 0x1000, 0x1000).unwrap();
    zone.spaces.open(space);
    zone.install_space(slot, mm).unwrap();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm,
            file_table: sibling.resources().files().id().raw(),
            generation: generation.raw(),
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    assert!(
        zone.requeue_preempted(slot, id, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(id)
    );
    let record = zone.record_ref(id);
    let control = sibling.thread().control_slot();
    control.bind_zone_record(record);
    binding.set_cpu_residency(super::residency::TaskCpuResidency::Zone {
        base: test_guest_cpu_state(17),
        record,
        origin: super::residency::ZoneResumeOrigin::GuestRecord,
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *binding.zone_load.lock() = Some(ZoneLoad {
        zone,
        entered: entered_tx,
        resume: resume_rx,
    });
    factory.install(&sibling, binding.clone());
    let pool = start_pool(scheduler.clone(), factory, 1);
    let authority = enqueue_root(&scheduler, &sibling, generation);
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!binding.address_space_is_retiring());
    let page = root.lifecycle_page();
    let _close = TerminalCustody::<Process, Live>::close_admission(&*page);
    let entry_binding = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(key.tid.raw() as u64),
        generation: carrick_core_abi::SnapshotGeneration::from_raw(generation.raw()),
        mm: carrick_core_abi::EntryMmKey::from_raw(mm),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(key.serial.raw()),
    };
    if terminal {
        let entry = control.entry().unwrap();
        let identity = ThreadTerminalIdentity::from_exit(
            entry_binding,
            Some(entry),
            carrick_sched_core::process::TerminationStatus::SUCCESS,
        )
        .unwrap();
        let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
            .begin()
            .reserve_member(&*page, control)
            .unwrap_or_else(|_| panic!("native member"));
        custody
            .retire_zone_current(
                control,
                &mut membership,
                entry_binding,
                carrick_core_abi::BornInZoneSource { zone, slot },
                id,
                &carrick_sched_core::OwedPasses::new(),
            )
            .unwrap();
        carrick_core::lifecycle::retire_cancelled_pool_member(&*page, entry, control, membership)
            .unwrap();
    } else {
        // Failure cleanup can release the same record but has no terminal
        // provenance. Process close and absence alone must still fail closed.
        assert_eq!(
            zone.release_current(
                slot,
                id,
                &carrick_sched_core::ShortLockSpin,
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_sched_core::CurrentRelease::Released,
        );
    }
    assert!(zone.live(record).is_none());
    assert!(
        control.host_retirement().is_none(),
        "native intent precedes host receipt"
    );
    assert!(root.exact_thread_is_live());
    resume_tx.send(()).unwrap();
    drop(authority);
    let shutdown = pool.shutdown();
    if !terminal {
        assert_eq!(
            shutdown
                .expect_err("absence is not terminal authority")
                .retired_workers(),
            1
        );
        assert_eq!(binding.progress.load(Ordering::SeqCst), 0);
        assert_eq!(binding.reaped_settlements.load(Ordering::SeqCst), 0);
        return;
    }
    let report = shutdown.expect("native terminal decline must preserve the worker");
    assert_eq!(report.created(), report.joined());
    assert_eq!(report.created(), report.destroyed());
    assert_eq!(binding.progress.load(Ordering::SeqCst), 0);
    assert_eq!(binding.reaped_settlements.load(Ordering::SeqCst), 1);
}

/// #1100 B: a host executor that cannot adopt a host-owned birth must not
/// release it and walk away. Before the fix `adopt_born_record` released
/// the record as `FirstEntryHost` and returned `Ok(false)`, leaving it on no
/// queue and with no owner; a missing host thread is a broken invariant
/// (the record is not cancelled, so no retirement owns it) and fails closed.
#[test]
fn host_birth_without_a_host_thread_fails_closed_not_dropped() {
    let (kernel, _root) = bootstrap(19_900);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let id = zone
        .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
            tid: 19_977,
            serial: 919_977,
            mm: 1,
            file_table: 1,
            generation: 0,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 1,
            control_slot: 1,
        })
        .unwrap();
    let record = zone.record_ref(id);
    assert!(zone.record(id).needs_host_first_entry());
    let custody = zone.claim_current_first_entry_activation(record).unwrap();
    let outcome = super::adopt_born_record(&scheduler, zone, custody);
    assert!(
        matches!(outcome, Err(super::NextError::Fatal(ref why)) if why.contains("no host thread")),
        "a host birth with no host thread must fail closed"
    );
}

/// Which executor path hands a first entry to `adopt_born_record`.
#[derive(Clone, Copy, Debug)]
enum FirstEntryArm {
    /// `take_pending_adoption`: the executor owes the thread it took off its vCPU.
    PendingAdoption,
    /// `take_service_head_for_executor` returned `ServiceHead::FirstEntry`.
    ServiceHead,
}

/// Drive `probe_zone_runnable` down one first-entry arm with a factory that
/// publishes through the production `publish_after_retirement`, and return
/// the ordering the shared observer saw. Only one of the two arms emits
/// `ExecutorTaken`, so the observation must not depend on it.
fn first_entry_order(
    arm: FirstEntryArm,
    id: i32,
) -> (
    Result<usize, carrick_kernel::el1_zone::first_entry_test_control::OrderError>,
    bool,
) {
    use carrick_kernel::el1_zone::first_entry_test_control::RetireBeforePublish;
    let (kernel, root) = bootstrap(id);
    root.thread().set_affinity(CpuAffinity::all(1));
    let published = Arc::new(AtomicBool::new(false));
    let script: BirthAdoptionScript = {
        let published = Arc::clone(&published);
        Arc::new(move |key, _frame, before_publish| {
            super::super::thread_adoption::publish_after_retirement(key, before_publish, || {
                published.store(true, Ordering::SeqCst);
                Ok(())
            })
            .map_err(|error| error.to_string())
        })
    };
    let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
    let key = sibling.thread().key();
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let identity = carrick_el1_abi::ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
        serial: key.serial.raw(),
        mm: sibling.shared().mm().id().raw(),
        file_table: sibling.resources().files().id().raw(),
        generation: 0,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 1,
        lifecycle_page: 1,
        control_slot: 1,
    };
    let slot = carrick_sched_core::SlotId::new(0);
    let record = match arm {
        FirstEntryArm::PendingAdoption => {
            let record = zone.record_ref(zone.alloc_host_runnable(identity).unwrap());
            crate::vcpu_loop::zone::owe_adoption(record);
            record
        }
        FirstEntryArm::ServiceHead => {
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                identity.mm,
                None,
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            let space = zone
                .spaces
                .publish_closed(identity.mm, 0x1000, 0x1000)
                .unwrap();
            zone.spaces.open(space);
            zone.install_space(slot, identity.mm).unwrap();
            let id = zone.alloc_record(identity).unwrap();
            assert!(
                zone.requeue_preempted(slot, id, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            zone.record_ref(id)
        }
    };
    assert!(zone.record(record.id).needs_host_first_entry());
    let observed = Arc::new(parking_lot::Mutex::new(RetireBeforePublish::default()));
    let subscription = {
        let observed = Arc::clone(&observed);
        crate::host_globals_tests::subscribe_first_entry(Arc::new(move |event| {
            observed.lock().observe(event)
        }))
    };
    let registration = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    crate::host_globals_tests::with_test_zone(zone, || {
        super::probe_zone_runnable(&scheduler, zone, slot, &registration)
            .unwrap_or_else(|_| panic!("{arm:?}: first-entry probe failed"));
    });
    drop(subscription);
    scheduler.unregister_executor(&registration).unwrap();
    assert!(
        zone.live(record).is_none(),
        "{arm:?}: the old first-entry record must be retired"
    );
    let verdict = observed.lock().verdict();
    (verdict, published.load(Ordering::SeqCst))
}

/// #4099: the futex word a ring birth's first-entry witnesses park on. An
/// asymmetric address: a write of any other word is visible.
#[cfg(test)]
const FIRST_ENTRY_GATE: u64 = 0x0000_7f5a_0042_4000;
/// The `futex_waitv` index a first-entry witness's wake returns: nonzero, so
/// a resume that wrote a constant zero is visible too.
#[cfg(test)]
const FIRST_ENTRY_WAKE_INDEX: u32 = 5;
/// A live user `x0` a preempted birth holds at an arbitrary instruction:
/// high bits set, so neither a zero, an errno nor a truncation survives.
#[cfg(test)]
const FIRST_ENTRY_LIVE_X0: u64 = 0x8000_dead_beef_cafe;
/// The instruction a preempted birth was stopped at (no `SVC` near it).
#[cfg(test)]
const FIRST_ENTRY_PREEMPTED_PC: u64 = 0x400500;
/// The instruction after a parked birth's futex `SVC`.
#[cfg(test)]
const FIRST_ENTRY_PARKED_PC: u64 = 0x4001fc;

/// #4099: start one ring birth's first host entry through the production
/// executor (`probe_zone_runnable` → `adopt_born_record`) and return the
/// frames its adoption loaded, as (pc, x8, x0). `ready` takes the birth's
/// unpublished record and makes it the host's first entry the way the ring
/// and the host do, inside the test zone; it returns the record.
#[cfg(test)]
fn first_entry_frames(
    pid: i32,
    ready: impl FnOnce(
        &'static carrick_el1_abi::ZoneTables,
        carrick_el1_abi::RecordId,
        u64,
    ) -> carrick_el1_abi::RecordRef,
) -> Vec<(u64, u64, u64)> {
    let (kernel, root) = bootstrap(pid);
    root.thread().set_affinity(CpuAffinity::all(1));
    let frames = Arc::new(parking_lot::Mutex::new(Vec::<(u64, u64, u64)>::new()));
    let script: BirthAdoptionScript = {
        let frames = Arc::clone(&frames);
        Arc::new(move |key, frame, before_publish| {
            frames.lock().push((frame.pc, frame.x[8], frame.x[0]));
            super::super::thread_adoption::publish_after_retirement(key, before_publish, || Ok(()))
                .map_err(|error| error.to_string())
        })
    };
    let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
    let key = sibling.thread().key();
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let mm = sibling.shared().mm().id().raw();
    let id = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm,
            file_table: sibling.resources().files().id().raw(),
            generation: 0,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 1,
            control_slot: 1,
        })
        .unwrap();
    let registration = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    let record = crate::host_globals_tests::with_test_zone(zone, || {
        let record = ready(zone, id, mm);
        assert!(
            matches!(
                zone.record(record.id).claim(),
                carrick_el1_abi::Claim::FirstEntryHost { .. }
            ),
            "the readied birth is a host first entry: {:?}",
            zone.record(record.id).claim()
        );
        // The executor took the birth off its queue: it owes its adoption.
        crate::vcpu_loop::zone::owe_adoption(record);
        super::probe_zone_runnable(
            &scheduler,
            zone,
            carrick_sched_core::SlotId::new(0),
            &registration,
        )
        .unwrap_or_else(|_| panic!("the first-entry probe failed"));
        record
    });
    scheduler.unregister_executor(&registration).unwrap();
    let frames = frames.lock().clone();
    // The adoption retired the record; one whose object operation is still
    // in custody stays `Retiring` for that operation's owner to finish.
    let rec = zone.record(record.id);
    assert!(
        if rec.has_object_operation() {
            matches!(rec.claim(), carrick_el1_abi::Claim::Retiring { .. })
        } else {
            zone.live(record).is_none()
        },
        "the first entry retired its record: claim {:?}, handback {:?}, loaded {frames:x?}",
        rec.claim(),
        rec.handback(),
    );
    frames
}

/// The ring ran the birth into `futex(&gate, FUTEX_WAIT_PRIVATE, 0, ..)`
/// and parked it there, the way EL1 parks a futex wait: its saved context
/// sits after the `SVC` (or at it, for `position`), `x0` still the futex
/// word's address. Returns the park's sequence.
#[cfg(test)]
fn park_first_entry_birth_on_gate(
    zone: &carrick_el1_abi::ZoneTables,
    id: carrick_el1_abi::RecordId,
    mm: u64,
    position: carrick_sched_core::SavedSyscallPc,
) -> u32 {
    let guard = zone.futex_bucket(mm, FIRST_ENTRY_GATE);
    // SAFETY: the record is unpublished; this party owns its context.
    unsafe {
        let ctx = zone.record(id).ctx_mut();
        ctx.replace_saved_pc(FIRST_ENTRY_PARKED_PC, position);
        ctx.native.x[8] = 98;
        ctx.native.x[0] = FIRST_ENTRY_GATE;
        ctx.native.x[1] = 128;
    }
    let seq = zone.next_seq(id);
    zone.enqueue(
        &guard,
        id,
        seq,
        mm,
        FIRST_ENTRY_GATE,
        u32::MAX,
        FIRST_ENTRY_WAKE_INDEX,
    )
    .unwrap();
    zone.publish_park(id, seq);
    seq
}

/// The gate opens: the wake takes the parked birth's host transfer, which
/// makes it a host first entry.
#[cfg(test)]
fn wake_first_entry_birth(
    zone: &carrick_el1_abi::ZoneTables,
    mm: u64,
) -> carrick_el1_abi::RecordRef {
    let guard = zone.futex_bucket(mm, FIRST_ENTRY_GATE);
    let mut woken = [carrick_sched_core::WakeRecord::Empty];
    assert_eq!(
        zone.wake(&guard, mm, FIRST_ENTRY_GATE, u32::MAX, 1, &mut woken),
        1
    );
    drop(guard);
    let [mut woken] = woken;
    let record = woken
        .take_ready(&carrick_kernel::el1_zone::HostLockWait, &|owned| {
            carrick_sched_core::LockWait::complete_object_wake(
                &carrick_kernel::el1_zone::HostLockWait,
                owned.zone(),
                owned,
            )
        })
        .expect("the woken birth is published to the host");
    assert_eq!(
        zone.record(record.id).handback(),
        Some(carrick_el1_abi::Handback::Woken)
    );
    record
}

/// EL1 preempted the birth at an arbitrary user instruction (an IRQ frame:
/// no call in flight, a live `x0`) and queued it `Resumed`; the host then
/// takes it for a control action, making it a host first entry that keeps
/// its `Resumed` handback.
#[cfg(test)]
fn preempt_first_entry_birth(
    zone: &carrick_el1_abi::ZoneTables,
    id: carrick_el1_abi::RecordId,
) -> carrick_el1_abi::RecordRef {
    let record = preempt_first_entry_birth_for(zone, id, carrick_el1_abi::Handback::Control);
    assert_eq!(
        zone.record(id).handback(),
        Some(carrick_el1_abi::Handback::Resumed),
        "a host claim keeps a preempted birth's Resumed handback"
    );
    record
}

/// [`preempt_first_entry_birth`] with the host's claim for `kind`.
#[cfg(test)]
fn preempt_first_entry_birth_for(
    zone: &carrick_el1_abi::ZoneTables,
    id: carrick_el1_abi::RecordId,
    kind: carrick_el1_abi::Handback,
) -> carrick_el1_abi::RecordRef {
    // SAFETY: the record is unpublished; this party owns its context.
    unsafe {
        let ctx = zone.record(id).ctx_mut();
        ctx.replace_saved_pc(
            FIRST_ENTRY_PREEMPTED_PC,
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        );
        ctx.native.x[8] = 64;
        ctx.native.x[0] = FIRST_ENTRY_LIVE_X0;
    }
    assert!(matches!(
        zone.requeue_preempted(
            carrick_sched_core::SlotId::new(0),
            id,
            &carrick_sched_core::OwedPasses::new(),
        ),
        carrick_sched_core::Requeue::Queued
    ));
    let record = zone.record_ref(id);
    assert_eq!(
        carrick_kernel::el1_zone::claim(record, None, kind),
        carrick_el1_abi::HostClaim::Claimed
    );
    record
}

/// #4099: a birth EL1 ran in the ring parks in a futex wait (its saved
/// context is after the `SVC`, `x0` still the futex word's address). The
/// wake hands it to the host (`ZoneTables::wake`, so its claim becomes
/// `FirstEntryHost`), and the executor's first-entry adoption
/// (`probe_zone_runnable` → `adopt_born_record`) starts the thread. The
/// first entry must start with the wait ended: `x0` is the wake's result,
/// never the futex word's address the call was made with.
#[test]
fn serial_host_first_entry_of_a_woken_ring_birth_returns_its_wake() {
    let frames = first_entry_frames(19_950, |zone, id, mm| {
        park_first_entry_birth_on_gate(
            zone,
            id,
            mm,
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        );
        wake_first_entry_birth(zone, mm)
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PARKED_PC, 98, u64::from(FIRST_ENTRY_WAKE_INDEX))],
        "the first entry must start after the futex call with its wake's result in x0, \
         not the futex word's address"
    );
}

/// #4099 review P0-1 case 3: a group stop requested of a woken birth while
/// the host holds its first entry never replaces the wake: the first entry
/// still returns the `futex_waitv` index, not a spurious `0`.
#[test]
fn serial_host_first_entry_keeps_a_woken_births_wake_under_a_group_stop() {
    let frames = first_entry_frames(19_951, |zone, id, mm| {
        park_first_entry_birth_on_gate(
            zone,
            id,
            mm,
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        );
        let record = wake_first_entry_birth(zone, mm);
        assert_eq!(
            carrick_kernel::el1_zone::claim(record, None, carrick_el1_abi::Handback::GroupStop),
            carrick_el1_abi::HostClaim::AlreadyHost
        );
        record
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PARKED_PC, 98, u64::from(FIRST_ENTRY_WAKE_INDEX))],
        "a group stop must not replace a woken first entry's wake result"
    );
}

/// #4099 review P0-1 case 1: a birth EL1 preempted at an arbitrary user
/// instruction is parked in no call. A group stop requested while the host
/// holds its first entry never writes a call's return over its live `x0`.
#[test]
fn serial_host_first_entry_keeps_a_preempted_births_x0_under_a_group_stop() {
    let frames = first_entry_frames(19_952, |zone, id, _mm| {
        let record = preempt_first_entry_birth(zone, id);
        assert_eq!(
            carrick_kernel::el1_zone::claim(record, None, carrick_el1_abi::Handback::GroupStop),
            carrick_el1_abi::HostClaim::AlreadyHost
        );
        record
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PREEMPTED_PC, 64, FIRST_ENTRY_LIVE_X0)],
        "a preempted first entry must start with its own live x0"
    );
}

/// #4099 review P0-1 case 2: a signal claimed of a preempted birth while a
/// producer holds its first-entry placement is published to the record and
/// applied when the placement is released. It never becomes `-EINTR` in a
/// thread that is in no call.
#[test]
fn serial_host_first_entry_keeps_a_preempted_births_x0_under_a_placing_signal() {
    let frames = first_entry_frames(19_953, |zone, id, _mm| {
        let record = preempt_first_entry_birth(zone, id);
        let placement = zone
            .claim_first_entry_placement(record)
            .expect("the producer takes the birth's placement");
        assert_eq!(
            carrick_kernel::el1_zone::claim(record, None, carrick_el1_abi::Handback::Signal),
            carrick_el1_abi::HostClaim::Deferred
        );
        assert!(zone.release_first_entry_placement(placement));
        record
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PREEMPTED_PC, 64, FIRST_ENTRY_LIVE_X0)],
        "a signal must not become a preempted first entry's call return"
    );
}

/// #4099: a host claim that ends a birth's genuine futex park (a timer's
/// `Timeout`, a signal, a control action: `hand_back_foreign_timer` claims a
/// timed wait with `Control`) makes the first entry start with that wait
/// ended: `-ETIMEDOUT`, `-EINTR` or a spurious `0`, never the futex word.
#[test]
fn serial_host_first_entry_ends_a_claimed_park_with_its_claims_return() {
    for (pid, kind, value) in [
        (
            19_954,
            carrick_el1_abi::Handback::Timeout,
            carrick_abi::LINUX_ETIMEDOUT.guest_retval(),
        ),
        (
            19_955,
            carrick_el1_abi::Handback::Signal,
            carrick_abi::LINUX_EINTR.guest_retval(),
        ),
        (19_956, carrick_el1_abi::Handback::Control, 0),
    ] {
        let frames = first_entry_frames(pid, |zone, id, mm| {
            let seq = park_first_entry_birth_on_gate(
                zone,
                id,
                mm,
                carrick_sched_core::SavedSyscallPc::AfterSyscall,
            );
            let record = zone.record_ref(id);
            assert_eq!(
                carrick_kernel::el1_zone::claim(record, Some(seq), kind),
                carrick_el1_abi::HostClaim::Claimed
            );
            record
        });
        assert_eq!(
            frames,
            [(FIRST_ENTRY_PARKED_PC, 98, value as u64)],
            "a {kind:?}-claimed park must start with its wait ended"
        );
    }
}

/// #4099: a birth parked with its saved PC at its `SVC` replays the call
/// with its original arguments: its first entry keeps `x0`, the futex word.
#[test]
fn serial_host_first_entry_replays_a_park_saved_at_its_svc() {
    let frames = first_entry_frames(19_957, |zone, id, mm| {
        park_first_entry_birth_on_gate(zone, id, mm, carrick_sched_core::SavedSyscallPc::AtSyscall);
        wake_first_entry_birth(zone, mm)
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PARKED_PC, 98, FIRST_ENTRY_GATE)],
        "a call saved at its SVC must replay with its original x0"
    );
}

/// #4099/#4157: a birth whose park an owner continuation finishes keeps its
/// saved `x0` AND rewinds its `AfterSyscall` PC to the `SVC` instruction via
/// `host_resume`, so the resumed thread re-enters its owner continuation.
#[test]
fn serial_host_first_entry_leaves_an_owner_continuation_as_saved() {
    let frames = first_entry_frames(19_958, |zone, id, mm| {
        // SAFETY: the record is unpublished; this party owns it, and its
        // owner continuation is published before the park.
        unsafe {
            zone.record(id)
                .publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Syscall);
        }
        park_first_entry_birth_on_gate(
            zone,
            id,
            mm,
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        );
        wake_first_entry_birth(zone, mm)
    });
    assert_eq!(
        frames,
        [(
            FIRST_ENTRY_PARKED_PC - carrick_guest_arch::AARCH64_SVC_LEN,
            98,
            FIRST_ENTRY_GATE
        )],
        "an owner continuation after SVC must rewind to its SVC and keep original x0"
    );
}

/// #4157: an owner continuation already saved at its `SVC` (`AtSyscall`) is
/// never double-rewound at first host entry and keeps its original `x0`.
#[test]
fn serial_host_first_entry_owner_continuation_at_syscall_does_not_double_rewind() {
    let frames = first_entry_frames(19_960, |zone, id, mm| {
        // SAFETY: the record is unpublished; this party owns it, and its
        // owner continuation is published before the park.
        unsafe {
            zone.record(id)
                .publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Syscall);
        }
        park_first_entry_birth_on_gate(zone, id, mm, carrick_sched_core::SavedSyscallPc::AtSyscall);
        wake_first_entry_birth(zone, mm)
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PARKED_PC, 98, FIRST_ENTRY_GATE)],
        "an owner continuation already at its SVC must not double-rewind"
    );
}

/// #4157: the `ServiceHead::FirstEntry` arm of `probe_zone_runnable` (the exact
/// queue-take path used by HVF and Soft A64) rewinds an `OwnerContinuation(Syscall)`
/// birth with an asymmetric 48-bit PC and EL0 NZCV flags, and installs the rewound
/// `pc`/`trap_pc`/`elr_el1` and original `x0` into the shared
/// `ProcessThreadCpuReservation::for_born` image used by both ARM carriers.
#[test]
fn serial_host_first_entry_service_head_rewinds_owner_continuation_into_carrier_birth() {
    let (kernel, root) = bootstrap(19_961);
    root.thread().set_affinity(CpuAffinity::all(1));
    let mm = root.shared().mm().id();
    let GuestCpuState::Aarch64V1(base_cpu) = test_guest_cpu_state(0x7100) else {
        panic!("AArch64 fixture");
    };
    let mut base_cpu = (*base_cpu).clone();
    base_cpu.mm_generation = mm.raw();
    base_cpu.asid_generation = mm.raw();
    let template = crate::vcpu_loop::thread_adoption::ProcessThreadCpuTemplate::capture(
        &root,
        MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(base_cpu),
            mm,
            asid_generation: mm.raw(),
        },
    )
    .expect("capture process thread CPU template");
    let adopted_state = Arc::new(parking_lot::Mutex::new(None::<MigratableTaskState>));
    let script: BirthAdoptionScript = {
        let kernel_ref = Arc::clone(&kernel);
        let root_task_id = root.task().key().id;
        let adopted_state = Arc::clone(&adopted_state);
        Arc::new(move |key, frame, before_publish| {
            let ctx = kernel_ref
                .context(root_task_id, key.tid)
                .map_err(|e| e.to_string())?;
            let state = template
                .reserve()
                .for_born(&ctx, frame)
                .map_err(|e| e.to_string())?;
            super::super::thread_adoption::publish_after_retirement(key, before_publish, || {
                *adopted_state.lock() = Some(state);
                Ok(())
            })
            .map_err(|error| error.to_string())
        })
    };
    let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
    let key = sibling.thread().key();
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let slot = carrick_sched_core::SlotId::new(0);
    let identity = carrick_el1_abi::ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
        serial: key.serial.raw(),
        mm: mm.raw(),
        file_table: sibling.resources().files().id().raw(),
        generation: 0,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 1,
        lifecycle_page: 1,
        control_slot: 1,
    };
    let high_pc = 0x0000_aaaa_c0de_41fc_u64;
    let el0_nzcv = 0x6000_0000_u64;
    let passes = carrick_sched_core::OwedPasses::new();
    zone.drive(slot, 1, &passes);
    zone.publish_slot(slot, identity.mm, None, 0, &passes);
    zone.enter_guest(slot);
    let space = zone
        .spaces
        .publish_closed(identity.mm, 0x1000, 0x1000)
        .unwrap();
    zone.spaces.open(space);
    zone.install_space(slot, identity.mm).unwrap();
    let id = zone.alloc_record(identity).unwrap();
    // SAFETY: record is unpublished; this test owns its context.
    unsafe {
        let rec = zone.record(id);
        rec.publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Syscall);
        let ctx = rec.ctx_mut();
        ctx.replace_saved_pc(high_pc, carrick_sched_core::SavedSyscallPc::AfterSyscall);
        ctx.native.pstate = el0_nzcv;
        ctx.native.x[8] = 98;
        ctx.native.x[0] = FIRST_ENTRY_GATE;
        ctx.native.x[1] = 128;
    }
    assert!(zone.requeue_preempted(slot, id, &passes).is_queued());
    let record = zone.record_ref(id);
    let registration = scheduler
        .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
        .unwrap();
    crate::host_globals_tests::with_test_zone(zone, || {
        super::probe_zone_runnable(&scheduler, zone, slot, &registration)
            .unwrap_or_else(|_| panic!("ServiceHead first-entry probe failed"));
    });
    scheduler.unregister_executor(&registration).unwrap();
    assert!(
        zone.live(record).is_none(),
        "ServiceHead adoption must retire the zone record"
    );
    let state = adopted_state
        .lock()
        .take()
        .expect("ServiceHead must adopt the born thread");
    let GuestCpuState::Aarch64V1(cpu) = state.cpu else {
        panic!("AArch64 born state");
    };
    let expected_pc = high_pc - carrick_guest_arch::AARCH64_SVC_LEN;
    assert_eq!(
        cpu.pc, expected_pc,
        "ServiceHead birth must rewind pc to SVC"
    );
    assert_eq!(cpu.trap_pc, expected_pc);
    assert_eq!(cpu.elr_el1, expected_pc);
    assert_eq!(cpu.pstate, el0_nzcv);
    assert_eq!(cpu.gprs[0], FIRST_ENTRY_GATE);
    assert_eq!(cpu.gprs[8], 98);
}

/// #4157: negative witness — `FirstEntryContext::of_activation` refuses
/// `OwnerContinuation(OwnerEntry::Exception)` directly via `host_resume`,
/// `adopt_born_record` refuses a native-owned birth (`OwnerEntry::Exception`)
/// while releasing `Claim::Activating` back to `Claim::FirstEntryHost`, and
/// `probe_zone_runnable` on BOTH `PendingAdoption` and `ServiceHead` arms
/// refuses an invalid `OwnerContinuation(Syscall)` frame (non-EL0 `pstate`),
/// leaves the thread unadopted and saved context byte-identical, and releases
/// `FirstEntryActivation` custody back to `Claim::FirstEntryHost`.
#[test]
fn serial_host_first_entry_refuses_exception_owner_continuation_and_releases_custody() {
    // Part A: `FirstEntryContext::of_activation` itself refuses `OwnerEntry::Exception`
    // via `materialize_parked_host_ctx` -> `host_resume`, leaving the record untouched.
    // `adopt_born_record` also refuses it via `has_native_execution_owner()` and
    // releases `Claim::Activating` back to `Claim::FirstEntryHost`.
    {
        let (kernel, root) = bootstrap(19_962);
        root.thread().set_affinity(CpuAffinity::all(1));
        let sibling = abi_born_sibling_adopting(&kernel, &root, None);
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let region =
            carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
        // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
        let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: sibling.shared().mm().id().raw(),
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone
            .claim_current_first_entry_activation(record)
            .expect("host-runnable birth mints Claim::Activating");
        // SAFETY: exclusive activation custody is held by this single-threaded test.
        let saved_before = unsafe {
            let rec = zone.record(id);
            rec.publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Exception);
            let ctx = rec.ctx_mut();
            ctx.replace_saved_pc(
                FIRST_ENTRY_PARKED_PC,
                carrick_sched_core::SavedSyscallPc::AfterSyscall,
            );
            ctx.native.x[8] = 98;
            ctx.native.x[0] = FIRST_ENTRY_GATE;
            *ctx
        };
        let direct_err = super::carrier::aarch64::FirstEntryContext::of_activation(zone, &custody)
            .err()
            .expect("FirstEntryContext::of_activation must refuse OwnerEntry::Exception");
        assert!(
            direct_err.contains("owned zone continuation cannot resume on host"),
            "unexpected FirstEntryContext error: {direct_err}"
        );
        // SAFETY: exclusive activation custody is still held by this test.
        let saved_after_direct = unsafe { *zone.record(id).ctx_mut() };
        assert_eq!(
            saved_after_direct, saved_before,
            "refused FirstEntryContext must leave saved context byte-identical"
        );
        // Now hand the same activation custody into `adopt_born_record`: it must
        // refuse the native-owned birth AND release Claim::Activating -> FirstEntryHost.
        let adopt_err = crate::host_globals_tests::with_test_zone(zone, || {
            super::adopt_born_record(&scheduler, zone, custody)
        });
        assert!(
            matches!(
                adopt_err,
                Err(super::NextError::Fatal(ref why)) if why.contains("native-owned birth")
            ),
            "adopt_born_record must refuse OwnerEntry::Exception birth as native-owned"
        );
        assert!(
            sibling.thread().execution_state().generation().is_none(),
            "refused thread must remain unadopted"
        );
        assert_eq!(
            zone.record(record.id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "adopt_born_record refusal of native-owned birth must release Claim::Activating"
        );
    }

    // Part B: through production `probe_zone_runnable` on BOTH `PendingAdoption` and
    // `ServiceHead` arms, an `OwnerContinuation(Syscall)` record whose frame fails
    // `host_resume` (non-EL0 pstate) is refused, unadopted, byte-identical, and
    // released back to `Claim::FirstEntryHost`.
    for (entry_arm, pid) in [
        (FirstEntryArm::PendingAdoption, 19_963),
        (FirstEntryArm::ServiceHead, 19_975),
    ] {
        let (kernel, root) = bootstrap(pid);
        root.thread().set_affinity(CpuAffinity::all(1));
        let frames = Arc::new(parking_lot::Mutex::new(Vec::<(u64, u64, u64)>::new()));
        let script: BirthAdoptionScript = {
            let frames = Arc::clone(&frames);
            Arc::new(move |key, frame, before_publish| {
                frames.lock().push((frame.pc, frame.x[8], frame.x[0]));
                super::super::thread_adoption::publish_after_retirement(key, before_publish, || {
                    Ok(())
                })
                .map_err(|error| error.to_string())
            })
        };
        let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let region =
            carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
        // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
        let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let mm = sibling.shared().mm().id().raw();
        let slot = carrick_sched_core::SlotId::new(0);
        let identity = carrick_el1_abi::ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
            serial: key.serial.raw(),
            mm,
            file_table: sibling.resources().files().id().raw(),
            generation: 0,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 1,
            control_slot: 1,
        };
        let passes = carrick_sched_core::OwedPasses::new();
        let (record, saved_before) = match entry_arm {
            FirstEntryArm::PendingAdoption => {
                let id = zone.alloc_record(identity).unwrap();
                // SAFETY: unpublished record owned by this test.
                let before = unsafe {
                    let rec = zone.record(id);
                    rec.publish_owner_continuation(
                        carrick_sched_core::object_wait::OwnerEntry::Syscall,
                    );
                    let ctx = rec.ctx_mut();
                    ctx.replace_saved_pc(
                        FIRST_ENTRY_PARKED_PC,
                        carrick_sched_core::SavedSyscallPc::AfterSyscall,
                    );
                    ctx.native.pstate = 0x3c5;
                    ctx.native.x[8] = 98;
                    ctx.native.x[0] = FIRST_ENTRY_GATE;
                    *ctx
                };
                let seq = zone.next_seq(id);
                let guard = zone.futex_bucket(mm, FIRST_ENTRY_GATE);
                zone.enqueue(
                    &guard,
                    id,
                    seq,
                    mm,
                    FIRST_ENTRY_GATE,
                    u32::MAX,
                    FIRST_ENTRY_WAKE_INDEX,
                )
                .unwrap();
                zone.publish_park(id, seq);
                drop(guard);
                let record = zone.record_ref(id);
                assert_eq!(
                    zone.claim_for_host(
                        record,
                        Some(seq),
                        carrick_el1_abi::Handback::Control,
                        &carrick_kernel::el1_zone::HostLockWait,
                        &|owned| {
                            carrick_sched_core::LockWait::complete_object_wake(
                                &carrick_kernel::el1_zone::HostLockWait,
                                owned.zone(),
                                owned,
                            )
                        },
                        &passes,
                    ),
                    carrick_el1_abi::HostClaim::Claimed
                );
                crate::vcpu_loop::zone::owe_adoption(record);
                (record, before)
            }
            FirstEntryArm::ServiceHead => {
                zone.drive(slot, 1, &passes);
                zone.publish_slot(slot, mm, None, 0, &passes);
                zone.enter_guest(slot);
                let space = zone.spaces.publish_closed(mm, 0x1000, 0x1000).unwrap();
                zone.spaces.open(space);
                zone.install_space(slot, mm).unwrap();
                let id = zone.alloc_record(identity).unwrap();
                // SAFETY: unpublished record owned by this test.
                let before = unsafe {
                    let rec = zone.record(id);
                    rec.publish_owner_continuation(
                        carrick_sched_core::object_wait::OwnerEntry::Syscall,
                    );
                    let ctx = rec.ctx_mut();
                    ctx.replace_saved_pc(
                        FIRST_ENTRY_PARKED_PC,
                        carrick_sched_core::SavedSyscallPc::AfterSyscall,
                    );
                    ctx.native.pstate = 0x3c5;
                    ctx.native.x[8] = 98;
                    ctx.native.x[0] = FIRST_ENTRY_GATE;
                    *ctx
                };
                assert!(zone.requeue_preempted(slot, id, &passes).is_queued());
                (zone.record_ref(id), before)
            }
        };
        let registration = scheduler
            .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
            .unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            super::probe_zone_runnable(&scheduler, zone, slot, &registration)
        });
        scheduler.unregister_executor(&registration).unwrap();
        let outcome_desc = match &outcome {
            Ok(super::ZoneProbe::Empty) => "Ok(Empty)".to_string(),
            Ok(super::ZoneProbe::Consumed(Some(_))) => "Ok(Consumed(Some))".to_string(),
            Ok(super::ZoneProbe::Consumed(None)) => "Ok(Consumed(None))".to_string(),
            Err(super::NextError::Fatal(why)) => format!("Err(Fatal({why:?}))"),
            Err(super::NextError::Queue(err)) => format!("Err(Queue({err:?}))"),
            Err(super::NextError::CarrierClosing) => "Err(CarrierClosing)".to_string(),
        };
        assert!(
            matches!(
                outcome,
                Err(super::NextError::Fatal(ref why))
                    if why.contains("owned zone continuation cannot resume on host")
            ),
            "{entry_arm:?}: invalid OwnerContinuation must be refused at first entry: got {outcome_desc}, \
             claim={:?}, disposition={:?}",
            zone.record(record.id).claim(),
            zone.record(record.id).resume_disposition()
        );
        assert!(
            frames.lock().is_empty(),
            "{entry_arm:?}: refused invalid owner continuation must not adopt"
        );
        assert!(
            sibling.thread().execution_state().generation().is_none(),
            "{entry_arm:?}: refused thread must remain unadopted"
        );
        assert!(
            zone.live(record).is_some(),
            "{entry_arm:?}: refused record must not be retired"
        );
        assert_eq!(
            zone.record(record.id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "{entry_arm:?}: refusal must release Claim::Activating back to Claim::FirstEntryHost"
        );
        // SAFETY: record is host-owned in this single-threaded test.
        let saved_after = unsafe { *zone.record(record.id).ctx_mut() };
        assert_eq!(
            saved_after, saved_before,
            "{entry_arm:?}: refused first entry must leave saved context byte-identical"
        );
    }
}

/// #4157: negative witness — every invalid `OwnerContinuation(Syscall)` register
/// frame (zero PC, PC underflowing to zero after rewind, misaligned PC, non-EL0
/// `pstate`, or corrupt `saved_syscall_pc` word) is refused at first host entry,
/// leaves the thread unadopted and saved context unchanged, and releases
/// `FirstEntryActivation` custody back to `Claim::FirstEntryHost`.
#[test]
fn serial_host_first_entry_refuses_invalid_owner_continuation_pc_pstate_and_position() {
    use carrick_guest_arch::SavedSyscallPcWord;
    use carrick_sched_core::SavedSyscallPc::{AfterSyscall, AtSyscall};

    let high_pc = 0x0000_aaaa_c0de_41fc_u64;
    let valid_after = SavedSyscallPcWord::new(AfterSyscall);
    let valid_at = SavedSyscallPcWord::new(AtSyscall);
    let corrupt_word = SavedSyscallPcWord::from_stored(0x00de_ad00);

    for (pid, label, pc, pstate, word, expected_msg) in [
        (
            19_964,
            "zero pc at syscall",
            0,
            0,
            valid_at,
            "owned zone continuation cannot resume on host",
        ),
        (
            19_965,
            "pc underflow to zero after rewind",
            carrick_guest_arch::AARCH64_SVC_LEN,
            0,
            valid_after,
            "owned zone continuation cannot resume on host",
        ),
        (
            19_966,
            "misaligned pc",
            high_pc + 2,
            0,
            valid_after,
            "owned zone continuation cannot resume on host",
        ),
        (
            19_967,
            "non-EL0 pstate",
            high_pc,
            0x3c5,
            valid_after,
            "owned zone continuation cannot resume on host",
        ),
        (
            19_968,
            "corrupt saved_syscall_pc word",
            high_pc,
            0,
            corrupt_word,
            "corrupt syscall position",
        ),
    ] {
        let (kernel, root) = bootstrap(pid);
        root.thread().set_affinity(CpuAffinity::all(1));
        let frames = Arc::new(parking_lot::Mutex::new(Vec::<(u64, u64, u64)>::new()));
        let script: BirthAdoptionScript = {
            let frames = Arc::clone(&frames);
            Arc::new(move |key, frame, before_publish| {
                frames.lock().push((frame.pc, frame.x[8], frame.x[0]));
                super::super::thread_adoption::publish_after_retirement(key, before_publish, || {
                    Ok(())
                })
                .map_err(|error| error.to_string())
            })
        };
        let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let region =
            carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
        // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
        let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let mm = sibling.shared().mm().id().raw();
        let id = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm,
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        // SAFETY: unpublished record owned by this test.
        let saved_before = unsafe {
            let rec = zone.record(id);
            rec.publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Syscall);
            let ctx = rec.ctx_mut();
            ctx.replace_saved_pc_word(pc, word);
            ctx.native.pstate = pstate;
            ctx.native.x[8] = 98;
            ctx.native.x[0] = FIRST_ENTRY_GATE;
            *ctx
        };
        let guard = zone.futex_bucket(mm, FIRST_ENTRY_GATE);
        let seq = zone.next_seq(id);
        zone.enqueue(
            &guard,
            id,
            seq,
            mm,
            FIRST_ENTRY_GATE,
            u32::MAX,
            FIRST_ENTRY_WAKE_INDEX,
        )
        .unwrap();
        zone.publish_park(id, seq);
        drop(guard);
        let record = wake_first_entry_birth(zone, mm);
        let registration = scheduler
            .register_executor(Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default()))))
            .unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            crate::vcpu_loop::zone::owe_adoption(record);
            super::probe_zone_runnable(
                &scheduler,
                zone,
                carrick_sched_core::SlotId::new(0),
                &registration,
            )
        });
        scheduler.unregister_executor(&registration).unwrap();
        assert!(
            matches!(
                outcome,
                Err(super::NextError::Fatal(ref why)) if why.contains(expected_msg)
            ),
            "{label}: expected Fatal containing {expected_msg:?}"
        );
        assert!(frames.lock().is_empty(), "{label}: must not adopt");
        assert!(
            sibling.thread().execution_state().generation().is_none(),
            "{label}: thread must remain unadopted"
        );
        assert_eq!(
            zone.record(record.id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "{label}: refusal must release Claim::Activating back to Claim::FirstEntryHost"
        );
        // SAFETY: record is host-owned in this single-threaded test.
        let saved_after = unsafe { *zone.record(record.id).ctx_mut() };
        assert_eq!(saved_after, saved_before, "{label}: saved context mutated");
    }
}

/// #4157: every early return in `adopt_born_record` while holding
/// `FirstEntryActivation` releases custody back to `Claim::FirstEntryHost`
/// instead of stranding `Claim::Activating`, and an error *after* `before_publish`
/// retired the record leaves the record retired without erroring on release.
#[test]
fn adopt_born_record_early_returns_release_activation_custody() {
    let make_zone = || -> &'static carrick_el1_abi::ZoneTables {
        let region =
            carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
        // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
        unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        }
    };

    // 1. Missing host thread key (tid == 0).
    {
        let (kernel, _root) = bootstrap(19_969);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 0,
                serial: 0,
                mm: 1,
                file_table: 1,
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone.claim_current_first_entry_activation(record).unwrap();
        let outcome = super::adopt_born_record(&scheduler, zone, custody);
        assert!(matches!(
            outcome,
            Err(super::NextError::Fatal(ref why)) if why.contains("no host thread key")
        ));
        assert_eq!(
            zone.record(id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "missing host thread key must release Claim::Activating"
        );
    }

    // 2. NoHostThread (uncancelled): still fails closed AND releases custody.
    {
        let (kernel, _root) = bootstrap(19_970);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 19_978,
                serial: 919_978,
                mm: 1,
                file_table: 1,
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone.claim_current_first_entry_activation(record).unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            super::adopt_born_record(&scheduler, zone, custody)
        });
        assert!(matches!(
            outcome,
            Err(super::NextError::Fatal(ref why)) if why.contains("no host thread:")
        ));
        assert_eq!(
            zone.record(id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "NoHostThread fail-closed must release Claim::Activating"
        );
    }

    // 3. Factory returns Err BEFORE calling before_publish: custody released.
    {
        let (kernel, root) = bootstrap(19_971);
        root.thread().set_affinity(CpuAffinity::all(1));
        let script: BirthAdoptionScript = Arc::new(|_key, _frame, _before_publish| {
            Err("simulated pre-retire adoption failure".into())
        });
        let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: sibling.shared().mm().id().raw(),
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone.claim_current_first_entry_activation(record).unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            super::adopt_born_record(&scheduler, zone, custody)
        });
        assert!(matches!(
            outcome,
            Err(super::NextError::Fatal(ref why)) if why.contains("simulated pre-retire")
        ));
        assert_eq!(
            zone.record(id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "pre-retire factory Err must release Claim::Activating"
        );
    }

    // 4. Factory returns Err AFTER calling before_publish: record stays retired.
    {
        let (kernel, root) = bootstrap(19_972);
        root.thread().set_affinity(CpuAffinity::all(1));
        let script: BirthAdoptionScript = Arc::new(|_key, _frame, before_publish| {
            before_publish()?;
            Err("simulated post-retire adoption failure".into())
        });
        let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: sibling.shared().mm().id().raw(),
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone.claim_current_first_entry_activation(record).unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            super::adopt_born_record(&scheduler, zone, custody)
        });
        assert!(matches!(
            outcome,
            Err(super::NextError::Fatal(ref why)) if why.contains("simulated post-retire")
        ));
        assert!(
            zone.live(record).is_none(),
            "post-retire factory Err must leave the record retired"
        );
    }

    // 5. Factory returns Ok(()) WITHOUT calling before_publish: fails closed AND releases custody.
    {
        let (kernel, root) = bootstrap(19_973);
        root.thread().set_affinity(CpuAffinity::all(1));
        let script: BirthAdoptionScript = Arc::new(|_key, _frame, _before_publish| Ok(()));
        let sibling = abi_born_sibling_adopting(&kernel, &root, Some(script));
        let key = sibling.thread().key();
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm: sibling.shared().mm().id().raw(),
                file_table: sibling.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let custody = zone.claim_current_first_entry_activation(record).unwrap();
        let outcome = crate::host_globals_tests::with_test_zone(zone, || {
            super::adopt_born_record(&scheduler, zone, custody)
        });
        assert!(matches!(
            outcome,
            Err(super::NextError::Fatal(ref why)) if why.contains("omitted retirement")
        ));
        assert_eq!(
            zone.record(id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: record.incarnation,
            },
            "omitted retirement must release Claim::Activating"
        );
    }

    // 6. Non-zero generation cannot mint FirstEntryActivation at all (claim is
    // `Claim::Host`, never `Claim::FirstEntryHost`), enforced by construction.
    {
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 19_980,
                serial: 919_980,
                mm: 1,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        assert!(
            zone.claim_current_first_entry_activation(record).is_none(),
            "non-zero generation must not mint FirstEntryActivation"
        );
    }

    // 7. Stale / recycled incarnation (!zone.live(record)) returns Ok(false)
    // cleanly without turning into a fatal release error and without disturbing
    // the newer occupant of the recycled slot.
    {
        let (kernel, _root) = bootstrap(19_981);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let zone = make_zone();
        let id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 19_982,
                serial: 919_982,
                mm: 1,
                file_table: 1,
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        let stale_record = zone.record_ref(id);
        let stale_custody = zone
            .claim_current_first_entry_activation(stale_record)
            .unwrap();
        zone.free_record(id);
        let recycled_id = zone
            .alloc_host_runnable(carrick_el1_abi::ThreadIdentity {
                tid: 19_983,
                serial: 919_983,
                mm: 1,
                file_table: 1,
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        assert_eq!(recycled_id, id, "freed slot should be recycled");
        let newer_record = zone.record_ref(recycled_id);
        assert_ne!(
            newer_record.incarnation, stale_record.incarnation,
            "recycled slot must advance incarnation"
        );
        let outcome = super::adopt_born_record(&scheduler, zone, stale_custody);
        assert!(
            matches!(outcome, Ok(false)),
            "stale incarnation must return Ok(false), not Fatal"
        );
        assert_eq!(
            zone.record(recycled_id).claim(),
            carrick_el1_abi::Claim::FirstEntryHost {
                incarnation: newer_record.incarnation,
            },
            "stale incarnation release must not touch recycled slot's newer incarnation"
        );
    }
}

/// #4157: two live worker threads racing `probe_zone_runnable` over two live
/// born `OwnerContinuation(Syscall)` threads (`AfterSyscall` and `AtSyscall`)
/// plus one refused `OwnerContinuation(Syscall)` born thread with non-EL0
/// `pstate` on the same zone adopt each valid birth exactly once with its exact
/// PC and `x0`, and leave the refused birth in `Claim::FirstEntryHost`.
#[test]
fn serial_host_first_entry_concurrent_owner_continuation_rewinds_once_under_contention() {
    use std::sync::Barrier;

    let (kernel, root) = bootstrap(19_974);
    root.thread().set_affinity(CpuAffinity::all(2));
    let adopted = Arc::new(parking_lot::Mutex::new(Vec::<(ThreadKey, u64, u64)>::new()));
    let script: BirthAdoptionScript = {
        let adopted = Arc::clone(&adopted);
        Arc::new(move |key, frame, before_publish| {
            super::super::thread_adoption::publish_after_retirement(key, before_publish, || {
                adopted.lock().push((key, frame.pc, frame.x[0]));
                Ok(())
            })
            .map_err(|error| error.to_string())
        })
    };
    let sib_after = abi_born_sibling_adopting(&kernel, &root, Some(script));
    let sib_at = abi_born_sibling_published(&kernel, &root);
    let sib_bad = abi_born_sibling_published(&kernel, &root);
    let scheduler = Arc::new(Scheduler::new(kernel));
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: TestEl1Region owns aligned, zeroed ABI storage for this test.
    let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let mm = root.shared().mm().id().raw();
    let alloc_and_park = |sib: &KernelContext,
                          pc: u64,
                          pstate: u64,
                          position: carrick_sched_core::SavedSyscallPc,
                          gate: u64|
     -> carrick_el1_abi::RecordRef {
        let key = sib.thread().key();
        let id = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(key.tid.raw()).raw(),
                serial: key.serial.raw(),
                mm,
                file_table: sib.resources().files().id().raw(),
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0b11,
                lifecycle_page: 1,
                control_slot: 1,
            })
            .unwrap();
        // SAFETY: unpublished record owned by this test.
        unsafe {
            let rec = zone.record(id);
            rec.publish_owner_continuation(carrick_sched_core::object_wait::OwnerEntry::Syscall);
            let ctx = rec.ctx_mut();
            ctx.replace_saved_pc(pc, position);
            ctx.native.pstate = pstate;
            ctx.native.x[8] = 98;
            ctx.native.x[0] = gate;
        }
        let guard = zone.futex_bucket(mm, gate);
        let seq = zone.next_seq(id);
        zone.enqueue(&guard, id, seq, mm, gate, u32::MAX, FIRST_ENTRY_WAKE_INDEX)
            .unwrap();
        zone.publish_park(id, seq);
        drop(guard);
        let record = zone.record_ref(id);
        assert_eq!(
            zone.claim_for_host(
                record,
                Some(seq),
                carrick_el1_abi::Handback::Control,
                &carrick_kernel::el1_zone::HostLockWait,
                &|owned| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &carrick_kernel::el1_zone::HostLockWait,
                        owned.zone(),
                        owned,
                    )
                },
                &carrick_sched_core::OwedPasses::new(),
            ),
            carrick_el1_abi::HostClaim::Claimed
        );
        record
    };

    let pc_after = 0x0000_aaaa_c0de_41fc_u64;
    let pc_at = 0x0000_bbbb_c0de_5200_u64;
    let gate_after = FIRST_ENTRY_GATE;
    let gate_at = FIRST_ENTRY_GATE + 0x100;
    let gate_bad = FIRST_ENTRY_GATE + 0x200;

    let rec_after = alloc_and_park(
        &sib_after,
        pc_after,
        0,
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
        gate_after,
    );
    let rec_at = alloc_and_park(
        &sib_at,
        pc_at,
        0,
        carrick_sched_core::SavedSyscallPc::AtSyscall,
        gate_at,
    );
    let rec_bad = alloc_and_park(
        &sib_bad,
        pc_after,
        0x3c5,
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
        gate_bad,
    );

    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let total_bad_refusals: usize = std::thread::scope(|scope| {
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for (slot_idx, order) in [
            (0usize, [rec_after, rec_at, rec_bad]),
            (1usize, [rec_at, rec_after, rec_bad]),
        ] {
            let scheduler = Arc::clone(&scheduler);
            let barrier = Arc::clone(&barrier);
            let share = host_globals.share();
            handles.push(scope.spawn(move || {
                crate::host_globals_tests::with_shared_test_zone(share, zone, || {
                    let reg = scheduler
                        .register_executor(Arc::new(WorkerKick::new(Arc::new(
                            ReceiptLog::default(),
                        ))))
                        .unwrap();
                    barrier.wait();
                    let mut bad_refusals = 0usize;
                    for rec in order {
                        crate::vcpu_loop::zone::owe_adoption(rec);
                        let res = super::probe_zone_runnable(
                            &scheduler,
                            zone,
                            carrick_sched_core::SlotId::new(slot_idx as u8),
                            &reg,
                        );
                        if rec == rec_bad {
                            match res {
                                Err(super::NextError::Fatal(why))
                                    if why.contains(
                                        "owned zone continuation cannot resume on host",
                                    ) =>
                                {
                                    bad_refusals += 1;
                                }
                                Ok(_) => {
                                    // Lost the race while the peer briefly held Claim::Activating;
                                    // must never have adopted `sib_bad`.
                                }
                                Err(super::NextError::Fatal(why)) => {
                                    panic!("unexpected fatal error on rec_bad: {why}")
                                }
                                Err(super::NextError::Queue(err)) => {
                                    panic!("unexpected queue error on rec_bad: {err:?}")
                                }
                                Err(super::NextError::CarrierClosing) => {
                                    panic!("unexpected CarrierClosing on rec_bad")
                                }
                            }
                        } else {
                            match res {
                                Ok(_) => {}
                                Err(super::NextError::Fatal(why)) => {
                                    panic!("valid owner continuation fatal: {why}")
                                }
                                Err(super::NextError::Queue(err)) => {
                                    panic!("valid owner continuation queue error: {err:?}")
                                }
                                Err(super::NextError::CarrierClosing) => {
                                    panic!("valid owner continuation CarrierClosing")
                                }
                            }
                        }
                    }
                    scheduler.unregister_executor(&reg).unwrap();
                    bad_refusals
                })
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("worker joined"))
            .sum()
    });
    drop(host_globals);
    assert!(
        total_bad_refusals >= 1,
        "at least one racing worker must observe the invalid owner continuation refusal"
    );

    let mut got = adopted.lock().clone();
    got.sort_by_key(|(k, _, _)| k.tid.raw());
    let mut expected = vec![
        (
            sib_after.thread().key(),
            pc_after - carrick_guest_arch::AARCH64_SVC_LEN,
            gate_after,
        ),
        (sib_at.thread().key(), pc_at, gate_at),
    ];
    expected.sort_by_key(|(k, _, _)| k.tid.raw());
    assert_eq!(
        got, expected,
        "each valid owner continuation must be adopted once with its exact PC and x0"
    );
    assert!(zone.live(rec_after).is_none());
    assert!(zone.live(rec_at).is_none());
    assert!(
        zone.live(rec_bad).is_some(),
        "refused invalid record must remain live"
    );
    assert_eq!(
        zone.record(rec_bad.id).claim(),
        carrick_el1_abi::Claim::FirstEntryHost {
            incarnation: rec_bad.incarnation,
        },
        "refused invalid record must not remain stranded in Claim::Activating"
    );
}

/// #4099: a birth with an object operation in custody: its operation's
/// owner settles the call, so a signal claimed of it never becomes the
/// first entry's `x0`.
#[test]
fn serial_host_first_entry_leaves_an_object_operation_in_custody_as_saved() {
    let frames = first_entry_frames(19_959, |zone, id, _mm| {
        // SAFETY: the record is unpublished; this party owns it and installs
        // an operation before it is ever queued.
        unsafe {
            zone.record(id)
                .restore_object_operation(
                    carrick_sched_core::object_wait::OperationToken::new(7, 1)
                        .expect("a plain operation token"),
                )
                .expect("an empty record takes the operation");
        }
        let record = preempt_first_entry_birth_for(zone, id, carrick_el1_abi::Handback::Signal);
        assert_eq!(
            zone.record(id).handback(),
            Some(carrick_el1_abi::Handback::Signal),
            "a claim of a record in custody settles its operation's handback"
        );
        record
    });
    assert_eq!(
        frames,
        [(FIRST_ENTRY_PREEMPTED_PC, 64, FIRST_ENTRY_LIVE_X0)],
        "an object operation's first entry must start as saved"
    );
}

/// #1572: retire the stopped birth before the successor is runnable, on
/// every path that adopts a first entry, and observe it on each.
#[test]
fn serial_host_pending_adoption_first_entry_retires_before_publication() {
    let (verdict, published) = first_entry_order(FirstEntryArm::PendingAdoption, 19_940);
    assert!(published, "pending-adoption arm never published");
    assert_eq!(verdict, Ok(1));
}

#[test]
fn serial_host_service_head_first_entry_retires_before_publication() {
    let (verdict, published) = first_entry_order(FirstEntryArm::ServiceHead, 19_941);
    assert!(published, "service-head arm never published");
    assert_eq!(verdict, Ok(1));
}

#[test]
fn serial_host_created_executor_first_run_after_teardown_retires_cleanly() {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let topology = Arc::new(carrick_vmm_hvf::trap::VcpuTopologyTestFixture::default());
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    topology.begin_vm().unwrap();
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let entry: NativeTerminalIdleEntry = {
        let topology = Arc::clone(&topology);
        Box::new(move || {
            topology.begin_teardown();
            topology.run(&mut false, || panic!("physical first entry after teardown"))
        })
    };
    // Linux can prove the executor's handling of the typed outcome; the
    // macOS binding above also drives production HVF first-entry admission.
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let entry: NativeTerminalIdleEntry = Box::new(|| Err(TrapError::CarrierClosing));
    let (kernel, _root) = bootstrap(19_903);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let factory = Arc::new(FakeFactory {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        topology: Some(Arc::clone(&topology)),
        native_terminal_entry: Some(Arc::new(parking_lot::Mutex::new(Some(entry)))),
        ..FakeFactory::default()
    });
    let pool = start_pool(scheduler, Arc::clone(&factory), 1);
    pool.wait_for_event(
        |event| matches!(event, ExecutorPoolEvent::Destroyed),
        Duration::from_secs(5),
    )
    .unwrap();
    let report = pool
        .shutdown()
        .expect("closing carrier is not an executor failure");
    assert_eq!(report.created(), 1);
    assert_eq!(report.destroyed(), 1);
    assert_eq!(report.joined(), 1);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    topology.end_vm().unwrap();
    let events = factory.events.lock();
    let created = events
        .iter()
        .find(|event| event.kind == BackendEventKind::Create)
        .unwrap();
    let destroyed = events
        .iter()
        .find(|event| event.kind == BackendEventKind::Destroy)
        .unwrap();
    assert_eq!(created.host_thread, destroyed.host_thread);
}

fn shared_futex_wait_continuation(
    context: &KernelContext,
    lease: Option<&ThreadExecutionLease>,
    generation: ExecutionGeneration,
    word: &std::sync::atomic::AtomicU32,
) -> (
    carrick_thread::thread::FutexKey,
    carrick_kernel::kernel::continuation::BlockedContinuation,
) {
    use carrick_guest_mem::{HostVa, SharedFutexLocation};
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, ContinuationCapture, RestartClass,
    };
    let address = word.as_ptr() as usize;
    let location = SharedFutexLocation::Direct {
        word: HostVa::new(address),
        waiter_key: address,
    };
    let futex_key = carrick_thread::platform_futex::carrier_shared_futex_key(location);
    let request = SyscallRequest::new(98, SyscallArgs([0; 6]));
    let restart = RestartClass::RestartSyscall;
    let capture = match lease {
        Some(lease) => ContinuationCapture::from_lease(context, lease, request, restart)
            .expect("capture leased shared-futex continuation"),
        None => ContinuationCapture::new(context, generation, request, restart)
            .expect("capture shared-futex continuation"),
    };
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::SharedFutexWait {
            target: carrick_kernel::dispatch::SharedFutexTarget::new(location, address),
            generation: context
                .kernel()
                .shared_futex()
                .table()
                .prepare_wait(futex_key),
            value: 0,
            timeout: None,
        },
        capture,
    )
    .expect("owned shared-futex continuation");
    (futex_key, continuation)
}

fn run_pool_futex_idle_witness(use_zone_lane: bool, publish_during_probe: bool, base_pid: i32) {
    struct DeathForwarder(std::sync::mpsc::Sender<Result<(), String>>);
    impl carrick_kernel::kernel::ExecutorDeathObserver for DeathForwarder {
        fn executor_died(&self, death: &carrick_kernel::kernel::ExecutorDeath) {
            let _ = self.0.send(Err(death.to_string()));
        }
    }

    let idle_kick = FakeIdleKick::default();
    let region = use_zone_lane.then(carrick_test_support::TestEl1Region::zeroed);
    let host_globals = use_zone_lane.then(carrick_test_support::HostGlobalsLease::acquire);
    let _zone_guards = if let (Some(region), Some(host_globals)) = (&region, &host_globals) {
        let published = host_globals.publish_el1_region(region.as_ptr());
        let guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);
        let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
        let slot = carrick_el1_abi::SlotId::new(0);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
        let slot_kick_handle = idle_kick.clone();
        let slot_kicker =
            carrick_kernel::el1_zone::register_slot_kicker(Box::new(move |kicked, _| {
                if kicked == slot {
                    carrick_hal::VcpuKick::kick(&slot_kick_handle);
                }
            }));
        Some((slot_kicker, guest_sched, published))
    } else {
        None
    };
    let expected_slot = use_zone_lane.then_some(carrick_el1_abi::SlotId::new(0));

    let (kernel, blocked) = bootstrap(base_pid);
    blocked.thread().set_affinity(CpuAffinity::all(1));
    let scheduler = Arc::new(single_cpu_scheduler(Arc::clone(&kernel)));
    let (outcome_tx, outcome_rx) = std::sync::mpsc::channel();
    scheduler.observe_executor_death(Arc::new(DeathForwarder(outcome_tx.clone())));

    let word = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let blocked_generation = publish(&blocked, 91);
    let (futex_key, continuation) =
        shared_futex_wait_continuation(&blocked, None, blocked_generation, &word);

    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    let terminal_forward = outcome_tx;
    let forwarder = thread::spawn(move || {
        if terminal_rx.recv().is_ok() {
            let _ = terminal_forward.send(Ok(()));
        }
    });

    let blocked_binding = FakeBinding::new(91, [Step::Block, Step::Exit]);
    blocked_binding.block_with_continuation(continuation);
    blocked_binding.notify_on_terminal_settlement(terminal_tx);
    let factory = Arc::new(FakeFactory {
        armed_idle: Some((expected_slot, idle_kick.clone())),
        ..FakeFactory::default()
    });
    factory.install(&blocked, Arc::clone(&blocked_binding));

    // Enqueue before starting the pool so pass 1 claims and runs `Step::Block`
    // immediately; the first `enter_guest_idle` call happens only after
    // `blocked` has genuinely enrolled and parked on `SharedFutexWait`.
    let authority = enqueue_root(&scheduler, &blocked, blocked_generation);

    let (woken_tx, woken_rx) = std::sync::mpsc::channel();
    let enter_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls = Arc::clone(&enter_calls);
    let hook_injected = Arc::new(AtomicBool::new(false));
    let hook_blocked_thread = Arc::clone(blocked.thread());

    let (on_enter, waker): (super::GuestIdleEnterHook, thread::JoinHandle<()>) =
        if publish_during_probe {
            let arrived = Arc::new(Barrier::new(2));
            let resume = Arc::new(Barrier::new(2));
            let (armed_gate_tx, armed_gate_rx) = std::sync::mpsc::channel();
            let hook_arrived = Arc::clone(&arrived);
            let hook_resume = Arc::clone(&resume);
            let on_enter: super::GuestIdleEnterHook = Arc::new(move |sched, zone_slot| {
                assert_eq!(zone_slot, expected_slot);
                hook_calls.fetch_add(1, Ordering::AcqRel);
                if matches!(
                    hook_blocked_thread.execution_state(),
                    ThreadExecutionState::Blocked { .. }
                ) && !hook_injected.swap(true, Ordering::AcqRel)
                {
                    sched
                        .install_pre_park_gate(Arc::clone(&hook_arrived), Arc::clone(&hook_resume));
                    let _ = armed_gate_tx.send(());
                }
            });
            let waker_kernel = Arc::clone(&kernel);
            let waker_word = Arc::clone(&word);
            let waker = thread::spawn(move || {
                let _keep_word = waker_word;
                if armed_gate_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                    return;
                }
                arrived.wait();
                assert_eq!(waker_kernel.shared_futex().table().wake(futex_key, 1), 1);
                woken_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("futex wake must kick the guest-idle worker");
                resume.wait();
            });
            (on_enter, waker)
        } else {
            let (enter_tx, enter_rx) = std::sync::mpsc::channel();
            let (wake_done_tx, wake_done_rx) = std::sync::mpsc::channel();
            let wake_done_rx = parking_lot::Mutex::new(wake_done_rx);
            let on_enter: super::GuestIdleEnterHook = Arc::new(move |_sched, zone_slot| {
                assert_eq!(zone_slot, expected_slot);
                hook_calls.fetch_add(1, Ordering::AcqRel);
                if matches!(
                    hook_blocked_thread.execution_state(),
                    ThreadExecutionState::Blocked { .. }
                ) && !hook_injected.swap(true, Ordering::AcqRel)
                {
                    enter_tx.send(()).expect("signal arm->probe edge");
                    wake_done_rx
                        .lock()
                        .recv_timeout(Duration::from_secs(5))
                        .expect("futex wake completed before arm_guest_idle");
                }
            });
            let waker_kernel = Arc::clone(&kernel);
            let waker_word = Arc::clone(&word);
            let waker = thread::spawn(move || {
                let _keep_word = waker_word;
                if enter_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                    return;
                }
                assert_eq!(waker_kernel.shared_futex().table().wake(futex_key, 1), 1);
                woken_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("futex wake must kick the guest-idle worker");
                wake_done_tx
                    .send(())
                    .expect("release worker to arm and post-arm probe");
            });
            (on_enter, waker)
        };

    let on_woken: super::GuestIdleWokenHook = Arc::new(move || {
        let _ = woken_tx.send(());
    });

    let pool = ExecutorPool::start_with_guest_idle_hooks(
        config(1),
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&factory),
        ExecutorBoundaryAudit::production(),
        Some(super::GuestIdleTestHooks {
            on_enter: Some(on_enter),
            on_woken: Some(on_woken),
        }),
    )
    .expect("start guest-idle executor pool");

    let verdict = outcome_rx.recv_timeout(Duration::from_secs(8));
    drop(authority);
    let shutdown = pool.shutdown();
    match verdict {
        Ok(Ok(())) => {}
        Ok(Err(death)) => panic!("pool worker died on lost idle wakeup: {death}"),
        Err(timeout) => {
            panic!("pool futex wakeup timed out ({timeout}); shutdown={shutdown:?}")
        }
    }
    waker.join().expect("waker thread finished");
    let _ = forwarder.join();
    let report = shutdown.expect("clean guest-idle pool shutdown");
    assert_eq!(report.created(), 1);
    assert_eq!(report.destroyed(), 1);
    assert_eq!(report.joined(), 1);
    assert!(
        enter_calls.load(Ordering::Acquire) >= 1,
        "guest idle lane was never entered"
    );
    assert!(matches!(
        blocked.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
    let (armed, arm_count, disarm_count, _) = idle_kick.snapshot();
    assert!(!armed, "idle arm must not outlive pool shutdown");
    assert_eq!(arm_count, disarm_count, "every idle arm must disarm once");
    let waits_at_load = factory.idle_waits_at_load.lock().clone();
    if publish_during_probe {
        assert_eq!(
            waits_at_load,
            vec![0, 1],
            "wake during probe must latch on armed kick and exit wait_in_guest once"
        );
    } else {
        assert_eq!(
            waits_at_load,
            vec![0, 0],
            "post-arm probe must claim pre-arm wake without entering wait_in_guest"
        );
    }
}

/// Real `ExecutorPool` physical-idle-lane witness for arm-before-probe (P1): a
/// real `SharedFutexWait` continuation wakes during the post-arm
/// `scheduler.try_take` probe after its scan and before `wait_in_guest`.
#[test]
fn physical_pool_wakes_when_futex_work_is_published_between_arm_and_wait() {
    run_pool_futex_idle_witness(false, true, 19_958);
}

/// Real `ExecutorPool` physical-idle-lane witness for the post-arm probe (P2):
/// a real `SharedFutexWait` continuation wakes right after
/// `enter_guest_idle(Physical)` and before `arm_guest_idle`; the post-arm
/// `scheduler.try_take` claims the runnable thread without entering `wait_in_guest`.
#[test]
fn physical_pool_post_arm_probe_claims_futex_work_without_guest_wait() {
    run_pool_futex_idle_witness(false, false, 19_959);
}

/// Real `ExecutorPool` zone-lane witness for arm-before-probe (Z1): a real
/// `SharedFutexWait` continuation wakes during the post-arm `probe_zone_runnable`
/// after its scan and before `wait_in_guest`. Because `arm_guest_idle` ran
/// before the probe, the slot kick latches on HAL's `ArmedKick` and
/// `wait_in_guest` returns immediately so the pool claims and finishes the thread.
#[test]
fn serial_host_zone_pool_wakes_when_futex_work_is_published_between_arm_and_wait() {
    run_pool_futex_idle_witness(true, true, 19_960);
}

/// Real `ExecutorPool` zone-lane witness for the post-arm probe (Z2): a real
/// `SharedFutexWait` continuation wakes after the pre-arm zone scan and before
/// `arm_guest_idle` (so its slot kick fires unarmed). The post-arm
/// `probe_zone_runnable` claims the runnable thread directly, disarms the kick,
/// and never enters `wait_in_guest`.
#[test]
fn serial_host_zone_pool_post_arm_probe_claims_futex_work_without_guest_wait() {
    run_pool_futex_idle_witness(true, false, 19_961);
}

/// #4118 P0 (Bug C, `terminal_owner_exit_group` & `terminal_owner_sigkill`):
/// when a host-owned root is blocked in `HostWait` and an idle seat returns
/// from `wait_in_guest` after a ring-owned sibling entered `Closing`
/// (`page.exit_wait().is_some()` + `control.request_host_exit()`), the shared
/// `next_runnable` idle exit wakes the blocked host member once so it can
/// publish its retirement receipt; a non-closing task is untouched, and a
/// second idle exit for the same closing page does not re-dispatch.
#[test]
fn serial_host_idle_exit_wakes_host_blocked_terminal_member_once() {
    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let (kernel, root) = bootstrap(41_186);
    publish(&root, 41_186);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
    let reg = scheduler
        .register_executor(kick.clone() as Arc<dyn ExecutorKick>)
        .expect("register executor");

    // Park `root` in Blocked(HostWait) as a blocked pipe reader is.
    scheduler.make_runnable(root.thread().key()).unwrap();
    let running = scheduler.take(&reg).unwrap();
    scheduler
        .settle_blocked(running, BlockedReason::HostWait)
        .unwrap();
    assert!(matches!(
        root.thread().execution_state(),
        ThreadExecutionState::Blocked {
            reason: BlockedReason::HostWait,
            ..
        }
    ));

    let kick_once_armed = |idle_kick: FakeIdleKick| {
        thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !idle_kick.snapshot().0 && std::time::Instant::now() < deadline {
                thread::yield_now();
            }
            carrick_hal::VcpuKick::kick(&idle_kick);
        })
    };

    // Negative: an idle exit while the task is still Open (`exit_wait().is_none()`)
    // must NOT wake the blocked host member.
    let phys_kick = FakeIdleKick::default();
    let kicker = kick_once_armed(phys_kick.clone());
    let phys_factory = FakeFactory {
        armed_idle: Some((None, phys_kick)),
        ..FakeFactory::default()
    };
    let mut physical_backend = phys_factory.create(&reg).unwrap();
    let taken_open = super::next_runnable(&scheduler, &mut physical_backend, &reg, &kick)
        .ok()
        .expect("physical idle exit while open");
    kicker.join().unwrap();
    assert!(taken_open.is_none());
    assert!(
        scheduler.try_take(&reg).unwrap().is_none(),
        "non-closing task must stay blocked across idle exit"
    );

    // Now the ring-owned sibling enters Closing on the shared lifecycle page.
    root.thread().control_slot().request_host_exit();
    root.lifecycle_page().publish_exit_wait(
        carrick_core_abi::EntryMmKey::from_raw(root.shared().mm().id().raw()),
        0x4200,
    );

    // Zone-lane idle exit (Soft A64 / HVF path) wakes the host-blocked member.
    // SAFETY: all-zero is the valid empty zone.
    let zone: &'static carrick_el1_abi::ZoneTables = unsafe {
        &*std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>())
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let slot = carrick_el1_abi::SlotId::new(0);
    let zone_kick = FakeIdleKick::default();
    let zone_factory = FakeFactory {
        armed_idle: Some((Some(slot), zone_kick.clone())),
        ..FakeFactory::default()
    };
    let mut zone_backend = zone_factory.create(&reg).unwrap();
    zone_backend.idle_slot = Some(slot);
    let kicker = kick_once_armed(zone_kick.clone());
    crate::host_globals_tests::with_test_zone(zone, || {
        let res = super::next_runnable(&scheduler, &mut zone_backend, &reg, &kick)
            .ok()
            .expect("zone idle exit");
        assert!(res.is_none());
    });
    kicker.join().unwrap();
    let woken = scheduler
        .try_take(&reg)
        .unwrap()
        .expect("idle exit on Closing page must wake host-blocked root member");
    assert_eq!(woken.thread().key(), root.thread().key());

    // Re-block root and verify a second idle exit for the same page does not
    // double-dispatch Closing wakes (the per-task latch already claimed it).
    scheduler
        .settle_blocked(woken, BlockedReason::HostWait)
        .unwrap();
    let kicker = kick_once_armed(zone_kick.clone());
    crate::host_globals_tests::with_test_zone(zone, || {
        let res = super::next_runnable(&scheduler, &mut zone_backend, &reg, &kick)
            .ok()
            .expect("second zone idle exit");
        assert!(res.is_none());
    });
    kicker.join().unwrap();
    assert!(
        scheduler.try_take(&reg).unwrap().is_none(),
        "second idle exit for the same Closing page must not re-dispatch"
    );

    // Also verify the physical idle lane (x86 CPL0 path) wakes a fresh closing
    // task through the exact same shared hook.
    let (phys_kernel, phys_root) = bootstrap(41_187);
    publish(&phys_root, 41_187);
    let phys_scheduler = Arc::new(Scheduler::new(Arc::clone(&phys_kernel)));
    let phys_reg = phys_scheduler
        .register_executor(kick.clone() as Arc<dyn ExecutorKick>)
        .expect("register physical executor");
    phys_scheduler
        .make_runnable(phys_root.thread().key())
        .unwrap();
    let phys_running = phys_scheduler.take(&phys_reg).unwrap();
    phys_scheduler
        .settle_blocked(phys_running, BlockedReason::HostWait)
        .unwrap();
    phys_root.thread().control_slot().request_host_exit();
    phys_root.lifecycle_page().publish_exit_wait(
        carrick_core_abi::EntryMmKey::from_raw(phys_root.shared().mm().id().raw()),
        0x5200,
    );
    let phys_kick2 = FakeIdleKick::default();
    let kicker = kick_once_armed(phys_kick2.clone());
    let phys_factory2 = FakeFactory {
        armed_idle: Some((None, phys_kick2)),
        ..FakeFactory::default()
    };
    let mut phys_backend2 = phys_factory2.create(&phys_reg).unwrap();
    let _ = super::next_runnable(&phys_scheduler, &mut phys_backend2, &phys_reg, &kick)
        .ok()
        .expect("physical idle exit");
    kicker.join().unwrap();
    let phys_woken = phys_scheduler
        .try_take(&phys_reg)
        .unwrap()
        .expect("physical idle exit on Closing page must wake host-blocked member");
    assert_eq!(phys_woken.thread().key(), phys_root.thread().key());

    scheduler.unregister_executor(&reg).unwrap();
    scheduler.close();
    phys_scheduler.unregister_executor(&phys_reg).unwrap();
    phys_scheduler.close();
}

/// #4141 end-to-end production-pool witness (director ruling (a), 2026-12-15):
/// two live threads on one guest CPU — a host-loaded leader that never yields
/// (compute-spinning or looping on host-forwarded syscalls) and a ring-owned
/// member whose `nanosleep` expires through production `expire_native_timers`
/// onto live slot 0 (`host_queued == 0`, `zone.queued_on_cpu(0) == 1`).
///
/// No EL1 slice timer exists in this pool: only the host preemption driver
/// reading `ZoneTables::queued_on_cpu(0)` and `should_preempt` /
/// `note_syscall_boundary` can preempt the leader so `next_runnable` enters
/// guest idle and EL1 `Sched::idle` runs the ring member within one slice.
fn run_zone_fairness_preemption_witness(syscall_loop: bool, base_pid: i32) {
    use carrick_el1_abi::{CurrentTask, SlotId};
    use carrick_sched_core::OwedPasses;

    struct ResetHandbackPublisher;
    impl Drop for ResetHandbackPublisher {
        fn drop(&mut self) {
            carrick_kernel::el1_zone::register_handback_publisher(Arc::new(|_| {}));
        }
    }

    const MM: u64 = 0x4141_1000;
    let region = carrick_test_support::TestEl1Region::zeroed();
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.as_ptr());
    let _guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);
    let _reset_handback = ResetHandbackPublisher;

    let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
    zone.publish_carrier_cpu_count(1);
    let slot = SlotId::new(0);
    let passes = OwedPasses::new();
    zone.drive(slot, 1, &passes);
    zone.publish_slot(slot, MM, Some(0), 0, &passes);
    zone.spaces.set_idle_ttbr(0x30000);
    let space = zone.spaces.publish_closed(MM, 0x10000, 0x10000).unwrap();
    zone.spaces.open(space);

    // Park a ring-owned member on a native timed wait, then move its timer
    // to carrier deadline custody as a host-leader load does (`reset_slot`).
    let member = zone
        .alloc_record(carrick_el1_abi::ThreadIdentity {
            tid: (base_pid + 1) as u64,
            serial: (base_pid + 1) as u64,
            mm: MM,
            file_table: 9,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1 << 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .expect("allocate ring member record");
    assert!(zone.mark_native_owned(member));
    let seq = zone.next_seq(member);
    {
        let guard = zone
            .lock(
                carrick_sched_core::ZoneTables::bucket_of(MM, 0x4400),
                &carrick_kernel::el1_zone::HostLockWait,
            )
            .unwrap();
        zone.arm_timer_result(slot, member, seq, carrick_guest_arch::NativeReturnWord(0))
            .unwrap();
        zone.enqueue(&guard, member, seq, MM, 0x4400, u32::MAX, 0)
            .unwrap();
    }
    zone.set_deadline(member, 100);
    zone.publish_park(member, seq);
    zone.leave_guest(slot, &carrick_kernel::el1_zone::HostLockWait, &passes);
    assert!(zone.take_foreign_timer(slot).unwrap().native);
    assert!(zone.reset_slot(slot));
    zone.drive(slot, 1, &passes);
    zone.publish_slot(slot, MM, Some(0), 0, &passes);

    let (kernel, leader) = bootstrap(base_pid);
    leader
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let control = leader.thread().control_slot();
    // SAFETY: this retained control is directly mapped in the VM-free fixture
    // so `place_service` queues the preempted host leader behind `member`.
    unsafe {
        control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
            core::ptr::from_ref(control).expose_provenance() as u64,
        ));
    }

    let scheduler = Arc::new(Scheduler::new_with_policy(
        Arc::clone(&kernel),
        Arc::new(GuestCpuPolicy::new(1)),
    ));
    carrick_kernel::el1_zone::register_handback_publisher(
        carrick_kernel::el1_zone::carrier_handback_publisher(
            Arc::downgrade(&scheduler),
            None,
            None,
        ),
    );

    let member_runs = Arc::new(AtomicUsize::new(0));
    let member_done = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(Barrier::new(2));
    let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
    let leader_binding = if syscall_loop {
        let binding = FakeBinding::new(414, [Step::SyscallsUntilDone]);
        *binding.syscall_loop_stop.lock() = Some((
            Arc::clone(&member_done),
            Instant::now() + Duration::from_secs(2),
        ));
        binding
    } else {
        FakeBinding::new(414, [Step::ComputeUntilKick, Step::Exit])
    };
    *leader_binding.entered.lock() = Some(Arc::clone(&entered));
    leader_binding.notify_on_terminal_settlement(terminal_tx);

    let idle_member_runs = Arc::clone(&member_runs);
    let idle_member_done = Arc::clone(&member_done);
    let task_ptr = unsafe {
        region
            .as_ptr()
            .add(carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize) as usize
    };
    let idle_handler: Box<dyn FnMut() + Send> = Box::new(move || {
        if zone.slot(slot).queued() == 0 || zone.head_needs_host(slot) {
            thread::yield_now();
            return;
        }
        // SAFETY: `region` outlives the executor pool (dropped after
        // `pool.shutdown()`), and slot 0's `CurrentTask` sits at `task_ptr`.
        let task = unsafe { &*(task_ptr as *const CurrentTask) };
        let mut cpu = carrick_el1::substrate::sched::FakeCpu::default();
        let counters = carrick_el1_abi::Counters::default();
        let mut sched = carrick_el1::substrate::sched::Sched {
            zone,
            slot,
            task,
            cpu: &mut cpu,
            user: &carrick_el1::substrate::sched::HardwareUserWord,
            counters: &counters,
            handoff: None,
        };
        assert_eq!(
            sched.idle(&mut carrick_el1_abi::TrapFrame::default(), u64::MAX),
            carrick_core::Served::Returned { switched: true },
            "EL1 idle must switch the queued ring member onto slot 0"
        );
        assert_eq!(
            zone.slot(slot).current(),
            Some(member),
            "EL1 idle must run the exact ring-owned member"
        );
        idle_member_runs.fetch_add(1, Ordering::AcqRel);
        idle_member_done.store(true, Ordering::Release);
        // The ring member finishes its turn and vacates slot 0 cleanly so the
        // host executor resumes the leader waiting behind it.
        zone.clear_current(slot);
        let _ = zone.release_space(slot);
        zone.free_record(member);
        zone.leave_guest(
            slot,
            &carrick_kernel::el1_zone::HostLockWait,
            &OwedPasses::new(),
        );
    });

    let factory = Arc::new(FakeFactory {
        zone_idle_entry: Some((slot, Arc::new(parking_lot::Mutex::new(idle_handler)))),
        ..FakeFactory::default()
    });
    factory.install(&leader, Arc::clone(&leader_binding));

    let generation = publish(&leader, 414);
    let authority = enqueue_root(&scheduler, &leader, generation);
    let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);

    // Wait until the host-loaded leader is actively running on CPU 0.
    entered.wait();
    assert_eq!(member_runs.load(Ordering::Acquire), 0);
    assert_eq!(scheduler.scheduler_summary().host_queued, 0);

    // Expire the ring member's timed park through the production carrier path.
    carrick_kernel::el1_zone::expire_native_timers(zone, carrick_sched_core::CounterTick::new(100));
    assert_eq!(
        scheduler.scheduler_summary().host_queued,
        0,
        "no host-queued row stands for the ring member"
    );

    // Wait for the fairness preemption, the ring member's turn in EL1 idle,
    // and the leader's clean exit BEFORE shutting down the pool, so shutdown's
    // own kick can never mask a missing fairness preemption.
    let settled = terminal_rx.recv_timeout(Duration::from_secs(3));
    drop(authority);
    let report = pool.shutdown();
    assert!(
        settled.is_ok(),
        "ring member must run and leader must settle BEFORE pool shutdown (member_runs={}, shutdown={report:?})",
        member_runs.load(Ordering::Acquire)
    );
    let report = report
        .expect("host fairness preemption must yield to the ring member and shut down cleanly");
    assert!(report.fair_preemption_enabled());
    assert_eq!(
        member_runs.load(Ordering::Acquire),
        1,
        "ring member must run beside the never-yielding host leader"
    );

    let events = factory.events.lock();
    let loads = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Load)
        .count();
    let saves = events
        .iter()
        .filter(|event| event.kind == BackendEventKind::Save)
        .count();
    assert_eq!(
        loads, 2,
        "ring member must run after exactly one leader fairness slice (1 spin + 1 post-member exit)"
    );
    assert_eq!(
        saves, 2,
        "leader must save once on fairness preemption and once on terminal exit"
    );
    assert!(matches!(
        leader.thread().execution_state(),
        ThreadExecutionState::Exited { .. }
    ));
}

#[test]
fn serial_host_zone_queued_ring_member_runs_within_one_slice_beside_compute_leader() {
    run_zone_fairness_preemption_witness(false, 19_970);
}

#[test]
fn serial_host_zone_queued_ring_member_runs_within_one_slice_beside_syscall_leader() {
    run_zone_fairness_preemption_witness(true, 19_972);
}

/// #4142: EL1 `rt_sigreturn` (`FamilyCompletion::FrameRestored`) exits through
/// `Action::ServedWithWork` -> `ExecutorExit::Syscall` whenever a `FAIRNESS`
/// kick lands mid-EL1 (`PENDING_HOST_KICK_BIT`), while caught-signal delivery
/// (`el0_signal_hook_entry`) exits via `ExecutorExit::Preempted`. Both set
/// `HOST_SLICE_REFRESH_BIT` at `El1Exit::seal`.
///
/// The shared `ExecutorPool` `'quantum` loop must consume `HOST_SLICE_REFRESH_BIT`
/// and call `refresh_fairness_slice_for_signal` on BOTH `ExecutorExit::Preempted`
/// and `ExecutorExit::Syscall`'s `should_preempt` branch, while still:
/// - capping refreshes at `MAX_SIGNAL_SLICE_REFRESHES` (2) per residency,
/// - clearing `HOST_SLICE_REFRESH_BIT` on non-preempted ordinary syscalls so it
///   cannot leak to a later syscall, and
/// - preempting an unrefreshed ordinary syscall when `FAIRNESS` is due.
#[test]
fn serial_host_signal_slice_refresh_preserves_quantum_on_syscall_and_preempted_boundaries() {
    use carrick_el1_abi::{CurrentTask, SlotId};
    use carrick_sched_core::OwedPasses;

    struct ResetHandbackPublisher;
    impl Drop for ResetHandbackPublisher {
        fn drop(&mut self) {
            carrick_kernel::el1_zone::register_handback_publisher(Arc::new(|_| {}));
        }
    }

    let run_case = |base_pid: i32, steps: Vec<Step>| -> (usize, usize, usize) {
        const MM: u64 = 0x51a0_1000;
        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        let _guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);
        let _reset_handback = ResetHandbackPublisher;

        let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
        zone.publish_carrier_cpu_count(1);
        let slot = SlotId::new(0);
        let passes = OwedPasses::new();
        zone.drive(slot, 1, &passes);
        zone.publish_slot(slot, MM, Some(0), 0, &passes);
        zone.spaces.set_idle_ttbr(0x30000);
        let space = zone.spaces.publish_closed(MM, 0x10000, 0x10000).unwrap();
        zone.spaces.open(space);

        // Keep one ring-owned member queued on slot 0 after `expire_native_timers`
        // so `PreemptionDriver` continuously sees fairness demand on CPU 0.
        let member = zone
            .alloc_record(carrick_el1_abi::ThreadIdentity {
                tid: (base_pid + 1) as u64,
                serial: (base_pid + 1) as u64,
                mm: MM,
                file_table: 9,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1 << 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .expect("allocate ring member record");
        assert!(zone.mark_native_owned(member));
        let seq = zone.next_seq(member);
        {
            let guard = zone
                .lock(
                    carrick_sched_core::ZoneTables::bucket_of(MM, 0x4400),
                    &carrick_kernel::el1_zone::HostLockWait,
                )
                .unwrap();
            zone.arm_timer_result(slot, member, seq, carrick_guest_arch::NativeReturnWord(0))
                .unwrap();
            zone.enqueue(&guard, member, seq, MM, 0x4400, u32::MAX, 0)
                .unwrap();
        }
        zone.set_deadline(member, 100);
        zone.publish_park(member, seq);
        zone.leave_guest(slot, &carrick_kernel::el1_zone::HostLockWait, &passes);
        assert!(zone.take_foreign_timer(slot).unwrap().native);
        assert!(zone.reset_slot(slot));
        zone.drive(slot, 1, &passes);
        zone.publish_slot(slot, MM, Some(0), 0, &passes);

        let (kernel, leader) = bootstrap(base_pid);
        leader
            .thread()
            .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
        let control = leader.thread().control_slot();
        // SAFETY: retained control lives for the test's kernel lifetime.
        unsafe {
            control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
                core::ptr::from_ref(control).expose_provenance() as u64,
            ));
        }

        let scheduler = Arc::new(Scheduler::new_with_policy(
            Arc::clone(&kernel),
            Arc::new(GuestCpuPolicy::new(1)),
        ));
        carrick_kernel::el1_zone::register_handback_publisher(
            carrick_kernel::el1_zone::carrier_handback_publisher(
                Arc::downgrade(&scheduler),
                None,
                None,
            ),
        );

        let member_runs = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Barrier::new(2));
        let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
        let leader_binding = FakeBinding::new(4142, steps);
        *leader_binding.entered.lock() = Some(Arc::clone(&entered));
        leader_binding.notify_on_terminal_settlement(terminal_tx);

        // When the leader legitimately preempts and places itself behind
        // `member`, let EL1 idle pop `member` and retire it so the leader is
        // adopted again and finishes its remaining steps cleanly.
        let idle_member_runs = Arc::clone(&member_runs);
        let task_ptr = unsafe {
            region
                .as_ptr()
                .add(carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize) as usize
        };
        let idle_handler: Box<dyn FnMut() + Send> = Box::new(move || {
            if zone.slot(slot).queued() == 0 || zone.head_needs_host(slot) {
                thread::yield_now();
                return;
            }
            let task = unsafe { &*(task_ptr as *const CurrentTask) };
            let mut cpu = carrick_el1::substrate::sched::FakeCpu::default();
            let counters = carrick_el1_abi::Counters::default();
            let mut sched = carrick_el1::substrate::sched::Sched {
                zone,
                slot,
                task,
                cpu: &mut cpu,
                user: &carrick_el1::substrate::sched::HardwareUserWord,
                counters: &counters,
                handoff: None,
            };
            if matches!(
                sched.idle(&mut carrick_el1_abi::TrapFrame::default(), u64::MAX),
                carrick_core::Served::Returned { switched: true }
            ) {
                idle_member_runs.fetch_add(1, Ordering::AcqRel);
                zone.clear_current(slot);
                let _ = zone.release_space(slot);
                zone.free_record(member);
                zone.leave_guest(
                    slot,
                    &carrick_kernel::el1_zone::HostLockWait,
                    &OwedPasses::new(),
                );
            }
        });

        let factory = Arc::new(FakeFactory {
            zone_idle_entry: Some((slot, Arc::new(parking_lot::Mutex::new(idle_handler)))),
            ..FakeFactory::default()
        });
        factory.install(&leader, Arc::clone(&leader_binding));

        let generation = publish(&leader, 4142);
        let authority = enqueue_root(&scheduler, &leader, generation);
        let pool = start_pool(Arc::clone(&scheduler), Arc::clone(&factory), 1);

        entered.wait();
        carrick_kernel::el1_zone::expire_native_timers(
            zone,
            carrick_sched_core::CounterTick::new(100),
        );

        let settled = terminal_rx.recv_timeout(Duration::from_secs(3));
        drop(authority);
        let report = pool.shutdown();
        assert!(
            settled.is_ok(),
            "leader must finish cleanly; shutdown={report:?}"
        );
        let report = report.expect("executor pool shutdown");
        let settled_runnable = report
            .events()
            .iter()
            .filter(|r| matches!(r.event, ExecutorPoolEvent::SettledRunnable { .. }))
            .count();
        let loads = factory
            .events
            .lock()
            .iter()
            .filter(|e| e.kind == BackendEventKind::Load)
            .count();
        (settled_runnable, loads, member_runs.load(Ordering::Acquire))
    };

    let slot = SlotId::new(0);

    // 1. Positive witness: rt_sigreturn (`ExecutorExit::Syscall` with
    //    HOST_SLICE_REFRESH_BIT) followed by el0_signal_hook_entry
    //    (`ExecutorExit::Preempted` with HOST_SLICE_REFRESH_BIT) both stay
    //    inside the same residency (0 fairness preemptions, 1 load).
    let (preemptions, loads, _member_runs) = run_case(
        19_980,
        vec![
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: true,
                as_syscall: true,
            },
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: true,
                as_syscall: false,
            },
            Step::Exit,
        ],
    );
    assert_eq!(
        (preemptions, loads),
        (0, 1),
        "signal slice refresh must preserve the residency across both Syscall (rt_sigreturn) and Preempted (signal delivery) boundaries"
    );

    // 2. Negative control (cap): exhausting MAX_SIGNAL_SLICE_REFRESHES (2) on
    //    a 3rd Syscall refresh MUST refuse and preempt the leader so a sibling
    //    cannot be starved.
    let (preemptions_cap, loads_cap, member_runs_cap) = run_case(
        19_984,
        vec![
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: true,
                as_syscall: true,
            },
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: true,
                as_syscall: true,
            },
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: true,
                as_syscall: true,
            },
            Step::Exit,
        ],
    );
    assert_eq!(
        (preemptions_cap, loads_cap, member_runs_cap),
        (1, 2, 1),
        "a 3rd signal slice refresh in one residency must exceed MAX_SIGNAL_SLICE_REFRESHES and preempt"
    );

    // 3. Negative control (non-leak + unrefreshed ordinary syscall): a
    //    non-preempted Syscall clears HOST_SLICE_REFRESH_BIT, and a subsequent
    //    ordinary Syscall once FAIRNESS arrives MUST preempt.
    let (preemptions_plain, loads_plain, member_runs_plain) = run_case(
        19_988,
        vec![
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: false,
                owe_refresh: true,
                as_syscall: true,
            },
            Step::SignalTransitionBoundary {
                slot,
                wait_kick: true,
                owe_refresh: false,
                as_syscall: true,
            },
            Step::Exit,
        ],
    );
    assert_eq!(
        (preemptions_plain, loads_plain, member_runs_plain),
        (1, 2, 1),
        "a non-preempted syscall must consume HOST_SLICE_REFRESH_BIT so a later ordinary syscall still preempts on FAIRNESS"
    );
}
