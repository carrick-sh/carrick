//! KVM task binding onto the shared executor submission authority.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

mod root_exec;

#[cfg(test)]
mod host_fd_binding_tests {
    use super::*;
    use carrick_x86_cpl0_host::host_readiness::BoundReadiness;
    use std::os::fd::AsRawFd;

    #[test]
    fn live_unbound_host_fd_cannot_be_named_by_cpl0() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = carrick_el1_abi::HostBoundFd::new(file.as_raw_fd()).unwrap();
        let bindings = bind_stdio_readiness([
            Some(StdioReadiness::Host(fd)),
            Some(StdioReadiness::AlwaysWritable),
            Some(StdioReadiness::AlwaysWritable),
        ])
        .unwrap();
        assert!(
            bindings
                .resolve(carrick_el1_abi::HostObjectBinding::STDIN)
                .is_some()
        );
        assert!(
            bindings
                .resolve(carrick_el1_abi::HostObjectBinding::from_host_fd(fd))
                .is_none()
        );
        drop(file);
        let Some(BoundReadiness::Host(owned)) =
            bindings.resolve(carrick_el1_abi::HostObjectBinding::STDIN)
        else {
            panic!("bound descriptor was not retained");
        };
        assert!(unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) } >= 0);
    }
}

use carrick_guest_mem::GuestMemory;
use carrick_hal::TrapError;
use carrick_hal::guest_arch_binding::{GuestArchBinding, core_arch::TaskIdentity};
use carrick_hal::threaded::GuestCpuState;
use carrick_kernel::kernel::objects::{ExecutionGeneration, MigratableTaskState, ThreadKey};
use carrick_kernel::kernel::{KernelContext, KernelTaskBinding, Scheduler, SubmissionAuthority};

use super::{
    ExactHardwareKick, ExecutorCpuReceipt, ExecutorExit, ExecutorSaveError,
    ExecutorSubmissionContext, GuestIdleExit, LoadedExecRetarget, PersistentExecutor,
    PersistentExecutorFactory, RunnableTask, SavedRunnable, SettledIdleSlot,
};
use super::{
    ExecBindingReplacement, ExecBindingTransition, ExecSuccessorCustody, PersistentTaskBinding,
    TaskBindingDirectory, TaskBindingResolver, TaskLoadIdentity,
};

use super::super::signal_ingress_producer::HostSignalIngressProducer;
use carrick_hal::x8664_arch::{SyscallNorm, X8664GuestArch};
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::{
    DispatchOutcome, FdWaitCompletion, StdioReadiness, SyscallDispatcher, SyscallRequest, WaitFds,
};
use carrick_kernel::kernel::continuation::{
    ContinuationResumeEffects, RestartDecision, fold_continuation_completion, resume_continuation,
};
use carrick_kernel::kernel::objects::ThreadExecutionLease;
use carrick_x86::arch_context::X86ArchContext;
use carrick_x86_cpl0_host::carrier_cpu::{CarrierCpuIo, CarrierRunExit};
use carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo;
use carrick_x86_cpl0_host::cpl0_boot::{
    ForwardSubject, GuestExitStatus, InitialSyscallDisposition, KernelStackSnapshot,
    PhysicalProcessExit, ProductionCpuFactory, ProductionCpuLease, ProductionForwardFrame,
};

/// A guest exception is an owned process outcome, separate from carrier failure.
#[derive(Debug)]
pub(crate) enum InitialProcessExit {
    OwnedExit {
        status: carrick_personality_linux::lifecycle::LinuxWaitStatus,
        exits: usize,
    },
    RunFailed {
        cause: carrick_core_abi::NativeRunFailureReport,
        exits: usize,
    },
    Exited {
        code: i32,
        exits: usize,
    },
    Fault {
        record: carrick_x86::FaultDoorbellRecord,
        exits: usize,
    },
}

pub(crate) fn initial_process_exit(exit: PhysicalProcessExit, exits: usize) -> InitialProcessExit {
    match exit {
        PhysicalProcessExit::Exited(status) => {
            match carrick_personality_linux::lifecycle::LinuxWaitStatus::from_termination_status(
                status,
            ) {
                Ok(status) => InitialProcessExit::OwnedExit { status, exits },
                Err(_) => InitialProcessExit::RunFailed {
                    cause: carrick_core_abi::NativeRunFailureReason::NativeInvalid
                        .at_caller()
                        .report(),
                    exits,
                },
            }
        }
        PhysicalProcessExit::RunFailed(cause) => InitialProcessExit::RunFailed { cause, exits },
    }
}

#[cfg(test)]
mod root_exit_validation_tests {
    use super::*;

    #[test]
    fn invalid_signal_root_exits_are_typed_run_failures() {
        for code in [0, 128, 256] {
            for core_dump in [false, true] {
                let outcome = PhysicalProcessExit::Exited(
                    carrick_sched_core::process::TerminationStatus::signaled(code, core_dump),
                );
                let outcome = initial_process_exit(outcome, 1);
                assert!(matches!(
                    outcome,
                    InitialProcessExit::RunFailed {
                        cause: carrick_core_abi::NativeRunFailureReport {
                            reason: carrick_core_abi::NativeRunFailureReason::NativeInvalid,
                            ..
                        },
                        exits: 1
                    }
                ));
            }
        }
    }
}
use carrick_x86_cpl0_host::host_readiness::{
    BoundHostFds, HostReadinessRequest, HostReadinessStep, ReadinessCrossing, ReadinessWait,
    StdioBinding, sample_host_readiness,
};

pub(crate) struct Cpl0PersistentExecutorFactory<M: CarrierCpuIo, Mem: CarrierMemoryIo = M> {
    physical: Arc<ProductionCpuFactory<M, Mem>>,
    dispatcher: Arc<Mutex<SyscallDispatcher>>,
    reporter: Arc<CompatReporter>,
    completed: mpsc::Sender<Result<InitialProcessExit, String>>,
    loaded_exits: Arc<AtomicUsize>,
    idle_exits: Arc<AtomicUsize>,
    total_exits: Arc<AtomicUsize>,
    max_loaded_exits: usize,
    max_idle_exits: usize,
    stats: Arc<Cpl0ForwardStats>,
    scheduler: Arc<Scheduler>,
    root_binding: Arc<Cpl0RootBinding>,
    bound_host_fds: Arc<BoundHostFds>,
    #[cfg(feature = "kvm-pool-test-control")]
    loaded_pre_entry_hook: Option<LoadedPreEntryHook<M::Kick>>,
    #[cfg(feature = "kvm-pool-test-control")]
    injected_death: Option<crate::prepare::KvmInjectedExecutorDeath>,
    #[cfg(feature = "kvm-pool-test-control")]
    off_root_kick_probe: Option<crate::prepare::KvmOffRootKickProbe>,
}

/// The run root's current task binding, shared by every executor of one
/// carrier. The idle lane serves root forwards and host files with it, so a
/// root `execve` replaces it for all executors at once.
pub(crate) struct Cpl0RootBinding(Mutex<Arc<Cpl0TaskBinding>>);

impl Cpl0RootBinding {
    pub(crate) fn new(root: Arc<Cpl0TaskBinding>) -> Self {
        Self(Mutex::new(root))
    }

    pub(crate) fn current(&self) -> Result<Arc<Cpl0TaskBinding>, TrapError> {
        self.0
            .lock()
            .map(|root| Arc::clone(&root))
            .map_err(|_| TrapError::Hypervisor("CPL0 root binding poisoned".into()))
    }

    /// Replace the exact predecessor root with its exec successor once
    /// `rebind` has moved the physical root custody. A predecessor that is
    /// no longer the root is stale: `rebind` does not run and nothing
    /// changes.
    fn replace_exec(
        &self,
        predecessor: &Arc<Cpl0TaskBinding>,
        successor: Arc<Cpl0TaskBinding>,
        rebind: impl FnOnce() -> Result<(), TrapError>,
    ) -> Result<(), TrapError> {
        let mut root = self
            .0
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 root binding poisoned".into()))?;
        if !Arc::ptr_eq(&root, predecessor) {
            return Err(TrapError::Hypervisor(
                "CPL0 exec retarget names a stale root binding".into(),
            ));
        }
        rebind()?;
        *root = successor;
        Ok(())
    }
}

/// The run dispatcher's stdio readiness, bound through the shared carrier
/// readiness authority.
fn bind_stdio_readiness(readiness: [Option<StdioReadiness>; 3]) -> Result<BoundHostFds, TrapError> {
    BoundHostFds::from_stdio(readiness.map(|readiness| {
        readiness.map(|readiness| match readiness {
            StdioReadiness::AlwaysWritable => StdioBinding::AlwaysWritable,
            StdioReadiness::Host(fd) => StdioBinding::Host(fd),
        })
    }))
}

#[derive(Debug, PartialEq, Eq)]
enum Cpl0ResumeEffect {
    Continue(Option<RestartDecision>),
    Refuse(carrick_abi::LinuxErrno),
}

fn route_cpl0_resume_effects(effects: ContinuationResumeEffects) -> Cpl0ResumeEffect {
    // The reservation's Drop requeues the exact signal. Until x86 signal
    // frames land, return an interrupt refusal to this guest call rather than
    // losing the signal or aborting the carrier.
    if effects.reserved_signal.is_some() {
        Cpl0ResumeEffect::Refuse(carrick_abi::LINUX_EINTR)
    } else {
        Cpl0ResumeEffect::Continue(effects.restart)
    }
}

#[cfg(test)]
mod resume_effect_tests {
    use super::*;
    use carrick_abi::SigSet;
    use carrick_kernel::kernel::continuation::test_support::bootstrap;
    use carrick_kernel::kernel::continuation::{
        ContinuationResumeEffects, ReservedSignal, RestartDecision,
    };

    #[test]
    fn reserved_signal_refuses_guest_call_and_requeues_the_reservation() {
        let (_kernel, context) = bootstrap(162_911);
        let authority = context.signal_authority();
        let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(10).unwrap();
        authority.enqueue_thread_standard(signal, None);
        let dequeued = authority.take_lowest_in(SigSet::EMPTY.with(10)).unwrap();
        let (generation, action) = authority.action_with_generation(signal);
        let reserved = ReservedSignal::kernel(
            authority.clone(),
            dequeued,
            generation,
            action,
            SigSet::EMPTY,
        );
        let effects = ContinuationResumeEffects {
            restart: Some(RestartDecision::NoRestart),
            reserved_signal: Some(reserved),
        };
        assert_eq!(
            route_cpl0_resume_effects(effects),
            Cpl0ResumeEffect::Refuse(carrick_abi::LINUX_EINTR)
        );
        assert!(authority.take_lowest_in(SigSet::EMPTY.with(10)).is_some());
    }

    #[test]
    fn restart_effect_stays_available_for_kvm_resume() {
        let effects = ContinuationResumeEffects {
            restart: Some(RestartDecision::Restart),
            reserved_signal: None,
        };
        assert_eq!(
            route_cpl0_resume_effects(effects),
            Cpl0ResumeEffect::Continue(Some(RestartDecision::Restart))
        );
    }
}

type Cpl0ForwardCounts = BTreeMap<&'static str, u64>;

#[derive(Default)]
pub(crate) struct Cpl0ForwardStats {
    host: Mutex<Cpl0ForwardCounts>,
    refusal: Mutex<Cpl0ForwardCounts>,
    authority_refusals: Mutex<Vec<ForwardAuthorityRefusal>>,
}

impl Cpl0ForwardStats {
    fn record(&self, class: crate::prepare::InitialForwardClass) -> Result<(), TrapError> {
        let map = match class {
            crate::prepare::InitialForwardClass::Host(_) => &self.host,
            crate::prepare::InitialForwardClass::Refuse(_) => &self.refusal,
        };
        Self::count(map, class.family())
    }

    /// Refusals of a forward the stopped task's authority cannot serve are
    /// counted beside the ENOSYS refusals, so a refused run shows them.
    fn record_authority_refusal(&self, refusal: ForwardAuthorityRefusal) -> Result<(), TrapError> {
        self.authority_refusals
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 forward counters poisoned".into()))?
            .push(refusal);
        Self::count(&self.refusal, refusal.family())
    }

    fn count(map: &Mutex<Cpl0ForwardCounts>, family: &'static str) -> Result<(), TrapError> {
        let mut map = map
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 forward counters poisoned".into()))?;
        let count = map.entry(family).or_default();
        *count = count
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("CPL0 forward counter overflow".into()))?;
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Result<(Cpl0ForwardCounts, Cpl0ForwardCounts), TrapError> {
        let host = self
            .host
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 forward counters poisoned".into()))?
            .clone();
        let refusal = self
            .refusal
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 forward counters poisoned".into()))?
            .clone();
        Ok((host, refusal))
    }

    pub(crate) fn authority_refusals(&self) -> Result<Vec<ForwardAuthorityRefusal>, TrapError> {
        Ok(self
            .authority_refusals
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 forward counters poisoned".into()))?
            .clone())
    }
}

pub(crate) struct Cpl0PersistentExecutorConfig<M: CarrierCpuIo, Mem: CarrierMemoryIo = M> {
    pub(crate) physical: Arc<ProductionCpuFactory<M, Mem>>,
    pub(crate) dispatcher: Arc<Mutex<SyscallDispatcher>>,
    pub(crate) reporter: Arc<CompatReporter>,
    pub(crate) completed: mpsc::Sender<Result<InitialProcessExit, String>>,
    pub(crate) max_loaded_exits: usize,
    pub(crate) max_idle_exits: usize,
    pub(crate) stats: Arc<Cpl0ForwardStats>,
    pub(crate) scheduler: Arc<Scheduler>,
    pub(crate) root_binding: Arc<Cpl0TaskBinding>,
    #[cfg(feature = "kvm-pool-test-control")]
    pub(crate) loaded_pre_entry_hook: Option<LoadedPreEntryHook<M::Kick>>,
    #[cfg(feature = "kvm-pool-test-control")]
    pub(crate) injected_death: Option<crate::prepare::KvmInjectedExecutorDeath>,
    #[cfg(feature = "kvm-pool-test-control")]
    pub(crate) off_root_kick_probe: Option<crate::prepare::KvmOffRootKickProbe>,
}

/// The CPL0 run's completion, applying the scheduler's executor-death
/// verdict: the run ends with the dead worker's error.
pub(crate) struct Cpl0ExecutorDeathCompletion {
    completed: mpsc::Sender<Result<InitialProcessExit, String>>,
}

impl Cpl0ExecutorDeathCompletion {
    pub(crate) const fn new(completed: mpsc::Sender<Result<InitialProcessExit, String>>) -> Self {
        Self { completed }
    }
}

impl carrick_kernel::kernel::ExecutorDeathObserver for Cpl0ExecutorDeathCompletion {
    fn executor_died(&self, death: &carrick_kernel::kernel::ExecutorDeath) {
        // The receiver takes the first completion only: a guest exit that
        // already ended the run stays the run's result.
        let _ = self.completed.send(Err(death.to_string()));
    }
}

/// Loaded-lane pre-entry hook for test control; it runs before every loaded
/// entry and receives the backend kick handle armed for that entry.
#[cfg(feature = "kvm-pool-test-control")]
pub(crate) type LoadedPreEntryHook<K> =
    Arc<dyn Fn(&std::sync::atomic::AtomicBool, &K) + Send + Sync + 'static>;

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> Cpl0PersistentExecutorFactory<M, Mem> {
    pub(crate) fn new(config: Cpl0PersistentExecutorConfig<M, Mem>) -> Result<Self, TrapError> {
        let bound_host_fds = {
            let dispatcher = config
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("CPL0 dispatcher poisoned".into()))?;
            Arc::new(bind_stdio_readiness([
                dispatcher.stdio_readiness(0),
                dispatcher.stdio_readiness(1),
                dispatcher.stdio_readiness(2),
            ])?)
        };
        Ok(Self {
            physical: config.physical,
            dispatcher: config.dispatcher,
            reporter: config.reporter,
            completed: config.completed,
            loaded_exits: Arc::new(AtomicUsize::new(0)),
            idle_exits: Arc::new(AtomicUsize::new(0)),
            total_exits: Arc::new(AtomicUsize::new(0)),
            max_loaded_exits: config.max_loaded_exits,
            max_idle_exits: config.max_idle_exits,
            stats: config.stats,
            scheduler: config.scheduler,
            root_binding: Arc::new(Cpl0RootBinding::new(config.root_binding)),
            bound_host_fds,
            #[cfg(feature = "kvm-pool-test-control")]
            loaded_pre_entry_hook: config.loaded_pre_entry_hook,
            #[cfg(feature = "kvm-pool-test-control")]
            injected_death: config.injected_death,
            #[cfg(feature = "kvm-pool-test-control")]
            off_root_kick_probe: config.off_root_kick_probe,
        })
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> PersistentExecutorFactory
    for Cpl0PersistentExecutorFactory<M, Mem>
{
    type Executor = Cpl0PersistentExecutor<M, Mem>;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        let guest_cpu = registration.bound_cpu().ok_or_else(|| {
            TrapError::Hypervisor("CPL0 physical executor has no registered guest CPU".into())
        })?;
        let physical = self.physical.claim(guest_cpu.as_usize())?;
        if physical.physical_slot()
            != Some(carrick_hal::guest_arch_binding::core_arch::CpuId::new(
                guest_cpu.as_u32(),
            ))
        {
            return Err(TrapError::Hypervisor(
                "claimed CPL0 physical slot differs from registered guest CPU".into(),
            ));
        }
        Ok(Cpl0PersistentExecutor {
            physical,
            dispatcher: Arc::clone(&self.dispatcher),
            reporter: Arc::clone(&self.reporter),
            completed: self.completed.clone(),
            loaded_exits: Arc::clone(&self.loaded_exits),
            idle_exits: Arc::clone(&self.idle_exits),
            total_exits: Arc::clone(&self.total_exits),
            max_loaded_exits: self.max_loaded_exits,
            max_idle_exits: self.max_idle_exits,
            stats: Arc::clone(&self.stats),
            scheduler: Arc::clone(&self.scheduler),
            root_binding: Arc::clone(&self.root_binding),
            binding: None,
            task: None,
            loaded_generation: None,
            completion_sent: false,
            bound_host_fds: Arc::clone(&self.bound_host_fds),
            external_signals: HostSignalIngressProducer::new(),
            idle_kick: M::for_current_thread_kick(),
            idle_armed: None,
            #[cfg(feature = "kvm-pool-test-control")]
            loaded_pre_entry_hook: self.loaded_pre_entry_hook.clone(),
            #[cfg(feature = "kvm-pool-test-control")]
            injected_death: self.injected_death,
            #[cfg(feature = "kvm-pool-test-control")]
            off_root_kick: self
                .off_root_kick_probe
                .clone()
                .map(OffRootKickTracker::new),
        })
    }
}

pub(crate) struct Cpl0PersistentExecutor<M: CarrierCpuIo, Mem: CarrierMemoryIo = M> {
    physical: ProductionCpuLease<M, Mem>,
    idle_kick: M::Kick,
    /// The idle peer's armed guest wait, from `arm_guest_idle` until
    /// `disarm_guest_idle` drops it.
    idle_armed: Option<carrick_hal::ArmedKick<M>>,
    dispatcher: Arc<Mutex<SyscallDispatcher>>,
    reporter: Arc<CompatReporter>,
    completed: mpsc::Sender<Result<InitialProcessExit, String>>,
    loaded_exits: Arc<AtomicUsize>,
    idle_exits: Arc<AtomicUsize>,
    total_exits: Arc<AtomicUsize>,
    max_loaded_exits: usize,
    max_idle_exits: usize,
    stats: Arc<Cpl0ForwardStats>,
    scheduler: Arc<Scheduler>,
    root_binding: Arc<Cpl0RootBinding>,
    binding: Option<Arc<Cpl0TaskBinding>>,
    task: Option<TaskIdentity>,
    loaded_generation: Option<ExecutionGeneration>,
    completion_sent: bool,
    bound_host_fds: Arc<BoundHostFds>,
    #[cfg(feature = "kvm-pool-test-control")]
    loaded_pre_entry_hook: Option<LoadedPreEntryHook<M::Kick>>,
    #[cfg(feature = "kvm-pool-test-control")]
    injected_death: Option<crate::prepare::KvmInjectedExecutorDeath>,
    #[cfg(feature = "kvm-pool-test-control")]
    off_root_kick: Option<OffRootKickTracker>,
    external_signals: HostSignalIngressProducer,
}

#[cfg(feature = "kvm-pool-test-control")]
struct ArmedOffRootKick {
    target: crate::prepare::KvmOffRootKickTarget,
    expected_root: carrick_hal::guest_arch_binding::core_arch::RootGpa,
    expected_binding: GuestArchBinding,
    expected_generation: ExecutionGeneration,
}

#[cfg(feature = "kvm-pool-test-control")]
struct OffRootKickTracker {
    probe: crate::prepare::KvmOffRootKickProbe,
    maintenance_armed: bool,
    retired_child_armed: bool,
    pending: Option<ArmedOffRootKick>,
}

#[cfg(feature = "kvm-pool-test-control")]
impl OffRootKickTracker {
    fn new(probe: crate::prepare::KvmOffRootKickProbe) -> Self {
        Self {
            probe,
            maintenance_armed: false,
            retired_child_armed: false,
            pending: None,
        }
    }
}

/// A reschedule check's verdict at one loaded boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reschedule {
    /// Save the lease and give the executor back.
    Preempt,
    /// Keep running the guest: nothing is asked of this boundary, or the
    /// reschedule stays owed (`need_resched` set) to the next boundary where
    /// the lease is the leader's to save.
    Continue,
}

struct RetainedForward {
    frame: ProductionForwardFrame,
    request: ForwardRequest,
}

#[derive(Clone, Copy)]
enum ForwardRequest {
    Syscall(SyscallRequest),
    HostReadiness(HostReadinessRequest),
}

impl ForwardRequest {
    fn syscall(self) -> Option<SyscallRequest> {
        match self {
            Self::Syscall(request) => Some(request),
            Self::HostReadiness(_) => None,
        }
    }
}

impl From<ForwardRequest> for carrick_kernel::kernel::continuation::BlockedContinuationRequest {
    fn from(request: ForwardRequest) -> Self {
        match request {
            ForwardRequest::Syscall(syscall) => Self::Syscall(syscall),
            ForwardRequest::HostReadiness(_) => Self::HostReadiness,
        }
    }
}

enum ForwardDecision {
    HostFile {
        address: carrick_guest_arch::KernelVa,
        record: Vec<u8>,
    },
    Immediate(InitialSyscallDisposition),
    Blocked(ForwardRequest, Box<DispatchOutcome>),
}

/// Whose authority a stopped forward runs under, from the CR3-authenticated
/// task identity the carrier resolved for the stopping CPU. Only the task
/// whose [`Cpl0TaskBinding`] this executor holds has a host `KernelContext`
/// and (on a loaded lane) a host execution lease. A CPL0-forked child has
/// neither: its fd table, credentials and waits live in the ring, and the
/// root's context or lease must never stand in for them. A member of the
/// bound task's own thread group (#2780) shares the process: the host fd
/// table, credentials and host-root resources are the process's, so its
/// crossing is served under the process's context as a
/// [`HostContextCrossing::Member`]. The execution lease stays the leader's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwardAuthority {
    Task,
    TaskMember,
    InZoneChild,
}

impl ForwardAuthority {
    fn of(task: TaskIdentity, binding: &Cpl0TaskBinding, subject: ForwardSubject) -> Self {
        if task != binding.arch().task() {
            return Self::InZoneChild;
        }
        match subject {
            ForwardSubject::Leader => Self::Task,
            ForwardSubject::Member { .. } => Self::TaskMember,
        }
    }

    /// How a crossing that needs the process's host task context is served
    /// for this authority; `None` when the stopped task owns no such context.
    const fn host_context_crossing(self, has_submission: bool) -> Option<HostContextCrossing> {
        match self {
            Self::Task => Some(HostContextCrossing::Owner {
                may_park: has_submission,
            }),
            Self::TaskMember => Some(HostContextCrossing::Member),
            Self::InZoneChild => None,
        }
    }

    /// Host-root file resources belong to the bound task's process: every
    /// member of its thread group resolves host files through them.
    const fn holds_host_root_resources(self) -> bool {
        matches!(self, Self::Task | Self::TaskMember)
    }
}

/// Whose crossing runs under the bound process's host task context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostContextCrossing {
    /// The bound task itself. A call that must wait parks on the execution
    /// lease this lane holds, when it holds one.
    Owner { may_park: bool },
    /// Another member of the bound task's thread group. The decision stays
    /// keyed on the member's own task key and generation (the stopped CPU's
    /// authenticated [`ForwardSubject::Member`]); only the process-wide host
    /// state is shared. Its outcome is a [`MemberCrossing`].
    Member,
}

/// The outcome of a thread-group member's crossing (#2780). A member has no
/// execution lease on this lane, so the split between a call that finished
/// and one that must wait is a type: nothing can park the stopped CPU, or
/// the leader's lease, on a member's wait.
enum MemberCrossing {
    /// The call finished without waiting; the stopped CPU resumes the member
    /// with this result.
    NonBlocking(InitialSyscallDisposition),
    /// The call must wait. It needs a continuation the member owns; the
    /// carrier builds none yet, so the run fails closed with
    /// [`ForwardAuthorityRefusal::BlockingWait`].
    Continuation,
}

impl MemberCrossing {
    /// Classify a member's dispatch outcome. A process terminal is never a
    /// member's crossing: the ring owns thread and group exit.
    fn of(outcome: &DispatchOutcome, native: u64) -> Result<Self, ForwardAuthorityRefusal> {
        match outcome {
            DispatchOutcome::Returned { value } => {
                Ok(Self::NonBlocking(InitialSyscallDisposition::Return(*value)))
            }
            DispatchOutcome::Errno { errno } => Ok(Self::NonBlocking(
                InitialSyscallDisposition::Refused(*errno),
            )),
            DispatchOutcome::Exit { .. } | DispatchOutcome::ThreadExit { .. } => {
                Err(ForwardAuthorityRefusal::HostTaskContext { native })
            }
            _ => Ok(Self::Continuation),
        }
    }

    fn settle(self) -> Result<ForwardDecision, ForwardAuthorityRefusal> {
        match self {
            Self::NonBlocking(disposition) => Ok(ForwardDecision::Immediate(disposition)),
            Self::Continuation => Err(ForwardAuthorityRefusal::BlockingWait),
        }
    }
}

/// A forward refused before any forward token is taken, because serving it
/// would borrow an authority the stopped task does not own. The run fails
/// closed with this reason; parking for in-zone children is follow-up work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAuthorityRefusal {
    /// The call needs a host task context (fd table, offsets, credentials)
    /// that an in-zone child does not have, or is a process terminal from a
    /// thread-group member. For a child it is a broken invariant: the ring
    /// answers a fork child's unstaged crossing in ring with a counted
    /// ENOSYS (`carrick_el1_linux::dispatch::unclaimed_native_syscall`), so
    /// none should reach the carrier.
    HostTaskContext { native: u64 },
    /// The call must wait, and a wait parks only on the waiting task's own
    /// execution lease; this executor holds none for the stopped task.
    BlockingWait,
}

impl ForwardAuthorityRefusal {
    const fn family(self) -> &'static str {
        match self {
            Self::HostTaskContext { .. } => "authority_host_task_context",
            Self::BlockingWait => "authority_blocking_wait",
        }
    }
}

impl std::fmt::Display for ForwardAuthorityRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostTaskContext { native } => write!(
                formatter,
                "forward refused: x86 syscall {native} from an in-zone child, or a process terminal from a thread-group member, reached the carrier (the ring answers it); it needs a host task context it does not own"
            ),
            Self::BlockingWait => formatter.write_str(
                "forward refused: a blocking wait needs the stopped task's own execution lease",
            ),
        }
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> Cpl0PersistentExecutor<M, Mem> {
    fn host_readiness_wait(
        request: HostReadinessRequest,
        fds: Vec<(carrick_el1_abi::HostBoundFd, carrick_abi::PollEvents)>,
    ) -> Option<DispatchOutcome> {
        let ReadinessWait::Until(timeout) = request.wait(std::time::Instant::now()) else {
            return None;
        };
        Some(DispatchOutcome::WaitOnFds {
            fds: WaitFds::host_readiness(fds),
            timeout,
            sig_mask: request.sig_mask,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        })
    }

    fn block_forward(
        binding: &Arc<Cpl0TaskBinding>,
        submission: &mut ExecutorSubmissionContext<'_>,
        request: ForwardRequest,
        outcome: DispatchOutcome,
        frame: Option<ProductionForwardFrame>,
    ) -> Result<ExecutorExit, TrapError> {
        let context = binding.fresh_context()?;
        let continuation = carrick_kernel::kernel::continuation::prepare_blocked_continuation(
            &context,
            submission.execution_lease_mut()?,
            request,
            outcome,
            Some(binding.futex()),
        )
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        if let Some(frame) = frame {
            let mut retained = binding
                .retained
                .lock()
                .map_err(|_| TrapError::Hypervisor("CPL0 retained frame poisoned".into()))?;
            if retained.is_some() {
                return Err(TrapError::Hypervisor(
                    "CPL0 forward already retained".into(),
                ));
            }
            *retained = Some(RetainedForward { frame, request });
        }
        Ok(ExecutorExit::BlockedContinuation {
            continuation: Box::new(continuation),
            vfork_activation: None,
        })
    }

    /// The task binding this executor has loaded, for the KVM exec
    /// retarget witness.
    #[cfg(feature = "kvm-pool-test-control")]
    pub(crate) fn loaded_binding(&self) -> Option<&Arc<Cpl0TaskBinding>> {
        self.binding.as_ref()
    }

    /// The run root binding every executor's idle lane serves, for the KVM
    /// exec retarget witness.
    #[cfg(feature = "kvm-pool-test-control")]
    pub(crate) fn root_binding(&self) -> Result<Arc<Cpl0TaskBinding>, TrapError> {
        self.root_binding.current()
    }

    fn task(&self) -> Result<TaskIdentity, TrapError> {
        self.task
            .ok_or_else(|| TrapError::Hypervisor("CPL0 executor has no loaded task".into()))
    }

    fn publish_exit(&mut self, result: InitialProcessExit) -> Result<(), TrapError> {
        self.completed
            .send(Ok(result))
            .map_err(|_| TrapError::Hypervisor("CPL0 completion receiver closed".into()))?;
        self.completion_sent = true;
        #[cfg(feature = "kvm-pool-test-control")]
        if self.injected_death == Some(crate::prepare::KvmInjectedExecutorDeath::AfterGuestExit) {
            return Err(TrapError::Hypervisor(
                "injected executor death after the guest exit".into(),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "kvm-pool-test-control")]
    fn maybe_inject_death_after_exec_seal(&self) -> Result<(), TrapError> {
        if self.injected_death == Some(crate::prepare::KvmInjectedExecutorDeath::AfterExecSealed)
            && self
                .physical
                .exec_owner_census()
                .is_ok_and(|census| census.sealed > census.adopted)
        {
            return Err(TrapError::Hypervisor(
                "injected executor death after exec seal".into(),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "kvm-pool-test-control")]
    fn arm_pending_off_root_kick_on_entry(
        &mut self,
    ) -> Result<Option<ArmedOffRootKick>, TrapError> {
        let Some(tracker) = &mut self.off_root_kick else {
            return Ok(None);
        };
        let Some(armed) = tracker.pending.take() else {
            return Ok(None);
        };
        if self.physical.cpu().live_root()? != armed.expected_root {
            return Err(TrapError::Hypervisor(
                "off-root kick test control lost its target root before entry".into(),
            ));
        }
        carrick_hal::VcpuKickDyn::kick(&self.idle_kick);
        Ok(Some(armed))
    }

    #[cfg(feature = "kvm-pool-test-control")]
    fn observe_off_root_kick(
        &self,
        task: TaskIdentity,
        armed: ArmedOffRootKick,
        stopped: &carrick_x86_cpl0_host::carrier_cpu::StoppedTaskExit,
    ) -> Result<(), TrapError> {
        let Some(tracker) = &self.off_root_kick else {
            return Ok(());
        };
        let cpu = self.physical.cpu();
        let stopped_root = cpu.live_root()?;
        let retained_loaded_custody = cpu.loaded_binding() == Some(armed.expected_binding)
            && self.task == Some(armed.expected_binding.task())
            && self.loaded_generation == Some(armed.expected_generation)
            && self
                .binding
                .as_ref()
                .is_some_and(|loaded| loaded.arch() == armed.expected_binding);
        tracker
            .probe
            .record(crate::prepare::KvmOffRootKickObservation {
                target: armed.target,
                expected_root: armed.expected_root,
                stopped_root,
                exit_is_kick: stopped.exit == CarrierRunExit::Kick,
                state_is_none: stopped.state.is_none(),
                child_binding_present: cpu.has_child_binding(stopped_root)?,
                can_save_loaded: cpu.can_save_loaded(task)?,
                retained_loaded_custody,
            })
            .map_err(TrapError::Hypervisor)
    }

    #[cfg(feature = "kvm-pool-test-control")]
    fn maybe_arm_off_root_kick_after_doorbell(
        &mut self,
        port: u16,
        expected_binding: GuestArchBinding,
    ) -> Result<(), TrapError> {
        let Some(tracker) = &mut self.off_root_kick else {
            return Ok(());
        };
        let cpu = self.physical.cpu();
        let live_root = cpu.live_root()?;
        let target = if port == carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT
            && tracker.probe.arm_retired_child_root
            && !tracker.retired_child_armed
        {
            if cpu.has_child_binding(live_root)? {
                return Err(TrapError::Hypervisor(
                    "ChildRetire left the retired child's binding registered".into(),
                ));
            }
            tracker.retired_child_armed = true;
            Some(crate::prepare::KvmOffRootKickTarget::RetiredChildRoot)
        } else if port == carrick_x86::cpl0_entry::WORK_PORT
            && tracker.probe.arm_maintenance_root
            && !tracker.maintenance_armed
            && cpu.maintenance_root() == Some(live_root)
        {
            tracker.maintenance_armed = true;
            Some(crate::prepare::KvmOffRootKickTarget::MaintenanceRoot)
        } else {
            None
        };
        if let Some(target) = target {
            let expected_generation = self.loaded_generation.ok_or_else(|| {
                TrapError::Hypervisor("off-root kick has no loaded generation".into())
            })?;
            tracker.pending = Some(ArmedOffRootKick {
                target,
                expected_root: live_root,
                expected_binding,
                expected_generation,
            });
        }
        Ok(())
    }

    fn service_syscall_trap(
        &mut self,
        task: TaskIdentity,
        exited: usize,
        submission: Option<&mut ExecutorSubmissionContext<'_>>,
    ) -> Result<ExecutorExit, TrapError> {
        let root;
        let binding = match self.binding.as_ref() {
            Some(binding) => binding,
            None => {
                root = self.root_binding.current()?;
                &root
            }
        };
        let has_submission = submission.is_some();
        let stats = &self.stats;
        let refuse = |refusal: ForwardAuthorityRefusal| -> Result<ForwardDecision, TrapError> {
            stats.record_authority_refusal(refusal)?;
            Err(TrapError::Hypervisor(refusal.to_string()))
        };
        let mut dispatcher = self
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("KVM dispatcher poisoned".into()))?;
        let (decision, token) = self.physical.capture_forward(task, |venue, frame| {
            // The stopped CPU names who asks: the bound task, a member of its
            // thread group, or an in-zone child.
            let authority = ForwardAuthority::of(task, binding, venue.subject());
            // Only the bound task may park, and only on the lease this lane holds.
            let host_context = authority.host_context_crossing(has_submission);
            let can_block = host_context == Some(HostContextCrossing::Owner { may_park: true });
            if frame.rax == carrick_el1_abi::HostFileCrossing::NUMBER {
                stats.record(crate::prepare::InitialForwardClass::Host("host-file"))?;
                if frame.rcx != carrick_el1_abi::HostFileCrossing::FRAME_TAG {
                    return Err(TrapError::Hypervisor("host file crossing tag".into()));
                }
                let address = carrick_guest_arch::KernelVa::new(frame.rdi);
                let len = usize::try_from(frame.rsi)
                    .map_err(|_| TrapError::Hypervisor("host file crossing length".into()))?;
                return Ok(ForwardDecision::HostFile {
                    address,
                    record: venue.capture_host_file(address, len)?,
                });
            }

            if frame.rax == carrick_el1_abi::HostObjectReleaseCrossing::NUMBER
                && frame.rcx == carrick_el1_abi::HostObjectReleaseCrossing::FRAME_TAG
            {
                // The carrier's stdio custody accepts only the exact
                // description it admitted at boot, once (#2820).
                venue.release_stdio(frame.rdi, frame.rsi, frame.rdx)?;
                return Ok(ForwardDecision::Immediate(
                    InitialSyscallDisposition::Return(0),
                ));
            }
            if frame.rax == carrick_el1_abi::HostObjectWriteCrossing::NUMBER
                && frame.rcx == carrick_el1_abi::HostObjectWriteCrossing::FRAME_TAG
            {
                let object = carrick_el1_abi::HostObjectBinding::from_encoded(frame.rdi as u32)
                    .filter(|_| frame.rdi <= u64::from(u32::MAX))
                    .ok_or_else(|| {
                        TrapError::Hypervisor("invalid host object write binding".into())
                    })?;
                if !venue.stopped_task_has_writable_host_object(object)? {
                    return Err(TrapError::Hypervisor(
                        "unauthenticated host object write binding".into(),
                    ));
                }
                if let Some(stdio_fd) = object.stdio_fd().filter(|fd| *fd == 1 || *fd == 2) {
                    let length = usize::try_from(frame.rdx).map_err(|_| {
                        TrapError::Hypervisor("host object write length overflow".into())
                    })?;
                    let bytes = venue
                        .read_bytes_prefix(frame.rsi, length)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!("host object write copy: {error}"))
                        })?;
                    return Ok(ForwardDecision::Immediate(
                        InitialSyscallDisposition::Return(
                            dispatcher.forward_stdio_bytes(stdio_fd, &bytes),
                        ),
                    ));
                }
                if let Some(host_fd) = object.host_fd() {
                    let fd_arg = u64::try_from(host_fd.raw()).map_err(|_| {
                        TrapError::Hypervisor("negative host object write fd".into())
                    })?;
                    let SyscallNorm::Plain(raw) =
                        X8664GuestArch::normalize_syscall(&carrick_guest_mem::X8664SyscallFrame {
                            rax: 1,
                            rdi: fd_arg,
                            rsi: frame.rsi,
                            rdx: frame.rdx,
                            r10: 0,
                            r8: 0,
                            r9: 0,
                        })
                    else {
                        return Err(TrapError::Hypervisor(
                            "unexpected arch_prctl normalizing x86 write".into(),
                        ));
                    };
                    let Some(host_context) = host_context else {
                        return refuse(ForwardAuthorityRefusal::HostTaskContext {
                            native: raw.native_number.0,
                        });
                    };
                    let kernel = binding.fresh_context()?;
                    let request =
                        SyscallRequest::from_raw(raw).with_current_guest_sp(Some(frame.rsp));
                    let outcome = dispatcher
                        .dispatch(&kernel, request, venue, &self.reporter)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "dispatch x86 host object write: {error}"
                            ))
                        })?;
                    if host_context == HostContextCrossing::Member {
                        return MemberCrossing::of(&outcome, raw.native_number.0)
                            .and_then(MemberCrossing::settle)
                            .or_else(refuse);
                    }
                    return match outcome {
                        DispatchOutcome::Returned { value } => Ok(ForwardDecision::Immediate(
                            InitialSyscallDisposition::Return(value),
                        )),
                        DispatchOutcome::Errno { errno } => Ok(ForwardDecision::Immediate(
                            InitialSyscallDisposition::Refused(errno),
                        )),
                        _ if !can_block => refuse(ForwardAuthorityRefusal::BlockingWait),
                        other => Ok(ForwardDecision::Blocked(
                            ForwardRequest::Syscall(request),
                            Box::new(other),
                        )),
                    };
                }
                return Err(TrapError::Hypervisor(
                    "invalid host object write binding".into(),
                ));
            }
            if let Some(readiness) =
                match ReadinessCrossing::decode(frame, std::time::Instant::now)? {
                    ReadinessCrossing::Other => None,
                    ReadinessCrossing::Refused(errno) => {
                        return Ok(ForwardDecision::Immediate(
                            InitialSyscallDisposition::Refused(errno),
                        ));
                    }
                    ReadinessCrossing::Request(readiness) => Some(readiness),
                }
            {
                self.stats
                    .record(crate::prepare::InitialForwardClass::Host("readiness"))?;
                return match sample_host_readiness(venue, &readiness, &self.bound_host_fds)? {
                    HostReadinessStep::Ready(value) => Ok(ForwardDecision::Immediate(
                        InitialSyscallDisposition::Return(value),
                    )),
                    HostReadinessStep::Wait(fds) => {
                        match Self::host_readiness_wait(readiness, fds) {
                            Some(_) if !can_block => refuse(ForwardAuthorityRefusal::BlockingWait),
                            Some(outcome) => Ok(ForwardDecision::Blocked(
                                ForwardRequest::HostReadiness(readiness),
                                Box::new(outcome),
                            )),
                            None => Ok(ForwardDecision::Immediate(
                                InitialSyscallDisposition::Return(0),
                            )),
                        }
                    }
                };
            }
            let syscall = carrick_guest_mem::X8664SyscallFrame {
                rax: frame.rax,
                rdi: frame.rdi,
                rsi: frame.rsi,
                rdx: frame.rdx,
                r10: frame.r10,
                r8: frame.r8,
                r9: frame.r9,
            };
            let raw = match X8664GuestArch::normalize_syscall(&syscall) {
                SyscallNorm::Plain(raw) => raw,
                SyscallNorm::ArchPrctl { code, addr } => {
                    let value = carrick_personality_linux::arch_prctl::service_arch_prctl(
                        venue, code, addr,
                    )?;
                    return Ok(ForwardDecision::Immediate(
                        InitialSyscallDisposition::Return(value),
                    ));
                }
            };
            let class = crate::prepare::classify_initial_x86_forward(raw.native_number, raw.args);
            if host_context.is_none()
                && matches!(class, crate::prepare::InitialForwardClass::Host(_))
            {
                // The ring answers a fork child's unstaged crossing in ring
                // (`unclaimed_native_syscall`); one reaching here is a broken
                // invariant, never served under the root's authority.
                return refuse(ForwardAuthorityRefusal::HostTaskContext {
                    native: raw.native_number.0,
                });
            }
            self.stats.record(class)?;
            match class {
                crate::prepare::InitialForwardClass::Host(_) => {}
                refusal @ crate::prepare::InitialForwardClass::Refuse(_) => {
                    self.reporter
                        .record(carrick_kernel::compat::CompatEvent::partial_syscall(
                            raw.number.0,
                            format!("x86_native_{}", raw.native_number.0),
                            carrick_kernel::compat::SyscallArgs::new(raw.args),
                            format!("cpl0_{}_owner_unbound", refusal.family()),
                        ));
                    return Ok(ForwardDecision::Immediate(
                        InitialSyscallDisposition::Refused(carrick_abi::LINUX_ENOSYS),
                    ));
                }
            }
            let kernel = binding.fresh_context()?;
            let request = SyscallRequest::from_raw(raw).with_current_guest_sp(Some(frame.rsp));
            let outcome = dispatcher
                .dispatch(&kernel, request, venue, &self.reporter)
                .map_err(|error| TrapError::Hypervisor(format!("dispatch x86 syscall: {error}")))?;
            if host_context == Some(HostContextCrossing::Member) {
                return MemberCrossing::of(&outcome, raw.native_number.0)
                    .and_then(MemberCrossing::settle)
                    .or_else(refuse);
            }
            match outcome {
                DispatchOutcome::Returned { value } => Ok(ForwardDecision::Immediate(
                    InitialSyscallDisposition::Return(value),
                )),
                DispatchOutcome::Errno { errno } => Ok(ForwardDecision::Immediate(
                    InitialSyscallDisposition::Refused(errno),
                )),
                DispatchOutcome::Exit { code } | DispatchOutcome::ThreadExit { code } => {
                    Ok(ForwardDecision::Immediate(InitialSyscallDisposition::Exit(
                        GuestExitStatus::from_linux_code(code),
                    )))
                }
                _ if !can_block => refuse(ForwardAuthorityRefusal::BlockingWait),
                other => Ok(ForwardDecision::Blocked(
                    ForwardRequest::Syscall(request),
                    Box::new(other),
                )),
            }
        })?;
        let decision = match decision {
            ForwardDecision::HostFile {
                address,
                mut record,
            } => {
                // Capture released physical custody. The shared host-file owner
                // resolves the caller's ring descriptor, never a host task fd.
                let source = if carrick_core_abi::host_file::reply(&record).is_some() {
                    None
                } else {
                    let served = if ForwardAuthority::of(task, binding, token.subject())
                        .holds_host_root_resources()
                    {
                        dispatcher.serve_host_root_file(
                            &binding.host_root_resources,
                            &mut record,
                            None,
                        )
                    } else {
                        dispatcher.serve_native_host_file(&mut record, None)
                    };
                    match served {
                        Ok(served) => served.retained_source,
                        Err(_) => {
                            carrick_core_abi::host_file::HostFileRequestView::parse(&mut record)
                                .and_then(|view| {
                                    view.reply(carrick_abi::LINUX_ENOSYS.guest_retval(), &[])
                                })
                                .map_err(|_| {
                                    TrapError::Hypervisor("host file refusal reply".into())
                                })?;
                            None
                        }
                    }
                };
                self.physical.with_retained_forward(task, &token, |venue| {
                    venue.complete_host_file(address, &mut record, source, |fd| {
                        dispatcher.admit_window_inode(fd)
                    })
                })?;
                ForwardDecision::Immediate(InitialSyscallDisposition::Return(0))
            }
            decision => decision,
        };
        drop(dispatcher);
        match decision {
            ForwardDecision::HostFile { .. } => {
                return Err(TrapError::Hypervisor("unsettled host file record".into()));
            }
            ForwardDecision::Blocked(request, outcome) => {
                let submission = submission.ok_or_else(|| {
                    TrapError::Hypervisor(ForwardAuthorityRefusal::BlockingWait.to_string())
                })?;
                return Self::block_forward(binding, submission, request, *outcome, Some(token));
            }
            ForwardDecision::Immediate(InitialSyscallDisposition::Return(value)) => {
                self.physical.complete_forward(task, token, value)?
            }
            ForwardDecision::Immediate(InitialSyscallDisposition::Refused(errno)) => self
                .physical
                .complete_forward(task, token, errno.guest_retval())?,
            ForwardDecision::Immediate(InitialSyscallDisposition::Exit(status)) => {
                self.publish_exit(InitialProcessExit::Exited {
                    code: status.code(),
                    exits: exited,
                })?;
                return Ok(ExecutorExit::Exited);
            }
        }
        // A physical peer parked after HLT may have acquired an
        // interrupt while this CPU stayed in the guest. The stopped
        // forward is the same bounded inspection point used by the
        // carrier's physical coordinator.
        self.scheduler.poke_executor_control();
        if has_submission {
            self.loaded_syscall_boundary()
        } else {
            Ok(ExecutorExit::Syscall)
        }
    }

    /// The exit for a completed loaded-lane crossing. The generic quantum
    /// loop may turn a syscall boundary into a preemption and save the lease
    /// there, so this is a syscall boundary only where the reschedule rule
    /// lets the lease be saved: the leader's own crossing on its root. A
    /// member's or a forked child's crossing resumes the guest instead, and
    /// a reschedule stays owed to the next boundary (#2962).
    fn loaded_syscall_boundary(&self) -> Result<ExecutorExit, TrapError> {
        let task = self.task()?;
        if self.physical.can_save_loaded_leader(task)? {
            Ok(ExecutorExit::Syscall)
        } else {
            Ok(ExecutorExit::ResumeEl1)
        }
    }

    /// The single terminal path for every executor lane: a lane error that
    /// ends the run reaches the run's completion receiver exactly once, so no
    /// early return can leave `prepare` waiting on a retired worker.
    fn settle_lane<T>(&mut self, result: Result<T, TrapError>) -> Result<T, TrapError> {
        if let Err(error) = &result
            && !self.completion_sent
        {
            let _ = self.completed.send(Err(error.to_string()));
            self.completion_sent = true;
        }
        result
    }

    /// The one reschedule rule for the loaded lane (#2962). Shutdown always
    /// preempts. A reschedule preempts wherever the save is the lease
    /// leader's own reloadable image
    /// ([`ProductionCpuLease::can_save_loaded_leader`]): the leader on its
    /// root, in user space or inside CPL0. On the maintenance root, a forked
    /// child or a thread-group member it stays owed: `need_resched` stays set
    /// and every later boundary (kick, crossing, entry) runs this rule again.
    fn reschedule(
        &self,
        task: TaskIdentity,
        need_resched: &AtomicBool,
    ) -> Result<Reschedule, TrapError> {
        if carrick_hal::vcpu_run::current_shutdown_requested()
            || (need_resched.load(Ordering::Acquire)
                && self.physical.can_save_loaded_leader(task)?)
        {
            Ok(Reschedule::Preempt)
        } else {
            Ok(Reschedule::Continue)
        }
    }

    fn run_loaded_lane(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let task = self.task()?;
        if self.reschedule(task, need_resched)? == Reschedule::Preempt {
            return Ok(ExecutorExit::Preempted);
        }
        let binding = self
            .binding
            .as_ref()
            .ok_or_else(|| TrapError::Hypervisor("KVM forward lost task binding".into()))?;
        let loaded_generation = self.loaded_generation.ok_or_else(|| {
            TrapError::Hypervisor("KVM forward has no loaded lease generation".into())
        })?;
        let lease = submission.execution_lease_mut()?;
        ForwardOwner::new(binding.thread, loaded_generation, binding.arch().task()).admit(
            lease.thread_key(),
            lease.generation(),
            self.task,
        )?;
        let context = binding.fresh_context()?;
        // The ring owner's control is retained supervisor metadata here, not
        // the host thread's arena slot (#3258).
        let target = self
            .physical
            .loaded_ring_owner_control(task)?
            .and_then(|owner| {
                super::super::signal_ingress_producer::cpl0_host_ingress_target(
                    &context,
                    owner,
                    loaded_generation,
                )
            });
        if target.is_some()
            && !context.thread().control_slot().native_signal_owner()
            && let Ok(custody) = carrick_core::lifecycle::MemberControlCustody::retain(
                context.thread().control_slot(),
            )
        {
            custody.commit_native_signal_owner();
        }
        let host_signal = Arc::clone(
            &self
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("KVM dispatcher poisoned".into()))?
                .host_signal,
        );
        self.external_signals
            .publish(self.physical.signal_ingress()?, target, |tid| {
                host_signal.take_pending_event_for(tid)
            })
            .map_err(|error| TrapError::Hypervisor(format!("KVM external ingress: {error:?}")))?;
        // Ingress can drain the host bridge into retained native pending
        // while the vCPU is stopped. Refresh host wait readiness before a
        // previously blocked continuation is sampled below.
        if let Some(owner) = self.physical.loaded_ring_owner_control(task)? {
            let _ = super::super::signal_ingress_producer::cpl0_host_ingress_target(
                &context,
                owner,
                loaded_generation,
            );
        }
        if let Some(binding) = self.binding.as_ref().cloned()
            && submission
                .execution_lease_mut()?
                .blocked_continuation()
                .is_some()
        {
            let retained = binding
                .retained
                .lock()
                .map_err(|_| TrapError::Hypervisor("KVM retained frame poisoned".into()))?
                .take()
                .ok_or_else(|| {
                    TrapError::Hypervisor("KVM blocked task lost forward frame".into())
                })?;
            let context = binding.fresh_context()?;
            let event = submission
                .execution_lease_mut()?
                .blocked_continuation()
                .ok_or_else(|| TrapError::Hypervisor("KVM continuation vanished".into()))?
                .ready_event()
                .map_err(|error| TrapError::Hypervisor(format!("KVM wake event: {error:?}")))?;
            let mut result =
                resume_continuation(submission.execution_lease_mut()?, event, &context)
                    .map_err(|error| TrapError::Hypervisor(format!("KVM resume: {error:?}")))?;
            let restart = match route_cpl0_resume_effects(result.take_resume_effects()) {
                Cpl0ResumeEffect::Continue(restart) => restart,
                Cpl0ResumeEffect::Refuse(errno) => {
                    self.physical
                        .complete_forward(task, retained.frame, errno.guest_retval())?;
                    return self.loaded_syscall_boundary();
                }
            };
            if restart == Some(carrick_kernel::kernel::continuation::RestartDecision::Restart)
                && matches!(
                    result.completion,
                    carrick_kernel::kernel::continuation::ContinuationCompletion::Errno(
                        carrick_abi::LINUX_EINTR
                    )
                )
            {
                result.completion =
                    carrick_kernel::kernel::continuation::ContinuationCompletion::Redispatch;
            }
            let mut dispatcher = self
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("KVM dispatcher poisoned".into()))?;
            let current_mm = submission
                .execution_lease_mut()?
                .task_state_authority()
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
            let outcome = self
                .physical
                .with_retained_forward(task, &retained.frame, |venue| {
                    let folded = fold_continuation_completion(
                        result.completion,
                        &dispatcher,
                        &context,
                        venue,
                        current_mm,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                    match folded {
                        Some(outcome) => Ok(outcome),
                        None if let ForwardRequest::HostReadiness(readiness) = retained.request => {
                            match sample_host_readiness(venue, &readiness, &self.bound_host_fds)? {
                                HostReadinessStep::Ready(value) => {
                                    Ok(DispatchOutcome::Returned { value })
                                }
                                HostReadinessStep::Wait(fds) => {
                                    Ok(Self::host_readiness_wait(readiness, fds)
                                        .unwrap_or(DispatchOutcome::Returned { value: 0 }))
                                }
                            }
                        }
                        None => dispatcher
                            .dispatch(
                                &context,
                                retained.request.syscall().ok_or_else(|| {
                                    TrapError::Hypervisor(
                                        "readiness request lacks its owner".into(),
                                    )
                                })?,
                                venue,
                                &self.reporter,
                            )
                            .map_err(|error| TrapError::Hypervisor(error.to_string())),
                    }
                })?;
            drop(dispatcher);
            match outcome {
                DispatchOutcome::Returned { value } => {
                    self.physical
                        .complete_forward(task, retained.frame, value)?;
                    return self.loaded_syscall_boundary();
                }
                DispatchOutcome::Errno { errno } => {
                    self.physical
                        .complete_forward(task, retained.frame, errno.guest_retval())?;
                    return self.loaded_syscall_boundary();
                }
                other => {
                    let mut slot = binding
                        .retained
                        .lock()
                        .map_err(|_| TrapError::Hypervisor("KVM retained frame poisoned".into()))?;
                    let request = retained.request;
                    *slot = Some(retained);
                    drop(slot);
                    return Self::block_forward(&binding, submission, request, other, None);
                }
            }
        }
        let lane_exited = self
            .loaded_exits
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("KVM exit count overflow".into()))?;
        if lane_exited > self.max_loaded_exits {
            return Err(TrapError::Hypervisor(
                "loaded KVM lane guest exit budget exceeded".into(),
            ));
        }
        let exited = self
            .total_exits
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("KVM total exit count overflow".into()))?;
        self.physical.publish_retained_slots()?;
        // The token disarms on drop: every way out that does not enter the
        // guest, the error included, disarms exactly once (the vCPU still
        // revokes its publication before reuse).
        let armed = self.physical.arm_loaded_kick(task, &self.idle_kick)?;
        #[cfg(feature = "kvm-pool-test-control")]
        if let Some(hook) = self.loaded_pre_entry_hook.clone() {
            hook(need_resched, armed.kick());
        }
        match self.reschedule(task, need_resched) {
            Ok(Reschedule::Continue) => {}
            decision => {
                drop(armed);
                decision?;
                return Ok(ExecutorExit::Preempted);
            }
        }
        // The host signal pump kicks this lane only once its kick is armed.
        // A host signal that arrived after this boundary's ingress publication
        // but before the arm would otherwise wait for an unrelated exit: take
        // it now, through the same publication, before entering (#3258).
        if let Some(target) = target
            && self.external_signals.pending_event().is_none()
            && host_signal.has_unblocked_pending_for(
                target.bridge_thread().raw(),
                carrick_abi::SigBlockMask::NONE,
            )
        {
            return Ok(ExecutorExit::ResumeEl1);
        }
        #[cfg(feature = "kvm-pool-test-control")]
        let armed_off_root = self.arm_pending_off_root_kick_on_entry()?;
        let stopped = self.physical.cpu_mut().run_loaded(task, &armed);
        drop(armed);
        let stopped = stopped
            .map_err(|error| TrapError::Hypervisor(format!("KVM stopped run boundary: {error}")))?;
        // The guest may have changed its mask or dispositions during this run.
        // A forwarded wait enrolls after this boundary, so its host readiness
        // mirror must reflect the retained native owner before enrollment.
        if let Some(owner) = self.physical.loaded_ring_owner_control(task)? {
            let _ = super::super::signal_ingress_producer::cpl0_host_ingress_target(
                &context,
                owner,
                loaded_generation,
            );
        }
        #[cfg(feature = "kvm-pool-test-control")]
        if let Some(armed) = armed_off_root {
            self.observe_off_root_kick(task, armed, &stopped)?;
        }
        match &stopped.exit {
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                let binding = self.binding.as_ref().ok_or_else(|| {
                    TrapError::Hypervisor("KVM doorbell lost task binding".into())
                })?;
                let kernel = binding.kernel_binding.kernel();
                let root = self.root_binding.current()?;
                let status = {
                    let mut host_file =
                        native_host_file_server(&self.dispatcher, &root.host_root_resources);
                    if *port == carrick_core_abi::service::ROOT_FORK_SEED_PORT {
                        self.physical.service_root_fork_seed(Some(task), |record| {
                            root_fork_seed(&self.dispatcher, &root.host_root_resources, record)
                        })?;
                        None
                    } else {
                        self.physical.service_physical_doorbell_with_host_file(
                            task,
                            &stopped.exit,
                            |served, doorbell| {
                                carrick_kernel::el1_delegation::settle_host_work_boundary(
                                    kernel, served, doorbell,
                                );
                            },
                            &mut host_file,
                            &mut |origin, payload| {
                                crate::runtime::exec::load_native_x86_exec(
                                    &self.dispatcher,
                                    origin,
                                    payload,
                                )
                            },
                        )?
                    }
                };
                self.scheduler.poke_executor_control();
                if let Some(status) = status {
                    self.publish_exit(initial_process_exit(status, exited))?;
                    Ok(ExecutorExit::Exited)
                } else if let Some(settled) = self.physical.take_root_exec_settlement() {
                    // The run root's exec settled on this lane (#2142): its
                    // Kernel half commits now, and the worker retargets the
                    // root before this CPU enters the guest again.
                    let predecessor = Arc::clone(binding);
                    let killed = {
                        let dispatcher = self.dispatcher.lock().map_err(|_| {
                            TrapError::Hypervisor("CPL0 dispatcher poisoned".into())
                        })?;
                        root_exec::serve_root_exec(&dispatcher, &predecessor, settled, submission)?
                    };
                    match killed {
                        None => Ok(ExecutorExit::ResumeEl1),
                        Some(killed) => {
                            tracing::error!(
                                target: "carrick::exec",
                                cause = %killed.cause,
                                "x86 root exec failed past its point of no return"
                            );
                            let signal = carrick_signal_core::policy::ExecPastNoReturn::SIGNAL;
                            self.publish_exit(InitialProcessExit::OwnedExit {
                                status:
                                    carrick_personality_linux::lifecycle::LinuxWaitStatus::signaled(
                                        signal.number() as u8,
                                        true,
                                    ),
                                exits: exited,
                            })?;
                            Ok(ExecutorExit::Exited)
                        }
                    }
                } else {
                    #[cfg(feature = "kvm-pool-test-control")]
                    {
                        self.maybe_inject_death_after_exec_seal()?;
                        let expected_binding = binding.arch();
                        self.maybe_arm_off_root_kick_after_doorbell(*port, expected_binding)?;
                    }
                    Ok(ExecutorExit::ResumeEl1)
                }
            }
            CarrierRunExit::SyscallTrap => {
                let forward_task = stopped
                    .state
                    .as_ref()
                    .map_or(task, |state| state.binding().task());
                self.service_syscall_trap(forward_task, exited, Some(submission))
            }
            // A kick preempts here or leaves its reschedule owed; re-entry
            // is not a syscall boundary, so the generic loop cannot preempt
            // around this rule.
            CarrierRunExit::Kick => match self.reschedule(task, need_resched)? {
                Reschedule::Preempt => Ok(ExecutorExit::Preempted),
                Reschedule::Continue => Ok(ExecutorExit::ResumeEl1),
            },
            CarrierRunExit::FaultDoorbellWord(first) => {
                let record = self.physical.capture_fault_record(task, *first)?;
                self.publish_exit(InitialProcessExit::Fault {
                    record,
                    exits: exited,
                })?;
                Ok(ExecutorExit::Exited)
            }
            CarrierRunExit::FaultException { .. } | CarrierRunExit::Halt => {
                Err(TrapError::Hypervisor("unexpected KVM task exit".into()))
            }
        }
    }

    /// The idle peer's guest wait. It owns no host task lease; see
    /// [`Self::service_syscall_trap`] for what it may serve.
    fn run_idle_lane(&mut self) -> Result<GuestIdleExit, TrapError> {
        if !self.physical.is_idle_peer_slot() || self.completion_sent {
            return Ok(GuestIdleExit::Unsupported);
        }
        self.physical.publish_retained_slots()?;
        // The pool arms every idle wait (`arm_guest_idle`) before its final
        // runnable check; an unarmed idle entry could lose that kick.
        let armed = self.idle_armed.as_ref().ok_or(TrapError::ArmedKickRefused(
            carrick_hal::ArmRefusal::Unarmed,
        ))?;
        match self.physical.run_idle_peer(armed)? {
            exit @ CarrierRunExit::PhysicalDoorbell { port, .. } => {
                let kernel = self.scheduler.kernel();
                let root = self.root_binding.current()?;
                let status = {
                    let mut host_file =
                        native_host_file_server(&self.dispatcher, &root.host_root_resources);
                    if port == carrick_core_abi::service::ROOT_FORK_SEED_PORT {
                        self.physical.service_root_fork_seed(None, |record| {
                            root_fork_seed(&self.dispatcher, &root.host_root_resources, record)
                        })?;
                        None
                    } else {
                        self.physical.service_idle_peer_doorbell_with_host_file(
                            &exit,
                            |served, doorbell| {
                                carrick_kernel::el1_delegation::settle_host_work_boundary(
                                    kernel, served, doorbell,
                                );
                            },
                            &mut host_file,
                            &mut |origin, payload| {
                                crate::runtime::exec::load_native_x86_exec(
                                    &self.dispatcher,
                                    origin,
                                    payload,
                                )
                            },
                        )?
                    }
                };
                if let Some(status) = status {
                    let exits = self.total_exits.load(Ordering::Acquire);
                    self.publish_exit(initial_process_exit(status, exits))?;
                } else {
                    #[cfg(feature = "kvm-pool-test-control")]
                    self.maybe_inject_death_after_exec_seal()?;
                }
                Ok(GuestIdleExit::Idle(SettledIdleSlot::admit(
                    self.zone_slot(),
                )?))
            }
            CarrierRunExit::SyscallTrap => {
                let lane_exited = self
                    .idle_exits
                    .fetch_add(1, Ordering::AcqRel)
                    .checked_add(1)
                    .ok_or_else(|| TrapError::Hypervisor("KVM exit count overflow".into()))?;
                if lane_exited > self.max_idle_exits {
                    return Err(TrapError::Hypervisor(
                        "idle KVM lane guest exit budget exceeded".into(),
                    ));
                }
                let exited = self
                    .total_exits
                    .fetch_add(1, Ordering::AcqRel)
                    .checked_add(1)
                    .ok_or_else(|| TrapError::Hypervisor("KVM total exit count overflow".into()))?;
                let task = self.physical.idle_peer_task()?;
                self.service_syscall_trap(task, exited, None)?;
                Ok(GuestIdleExit::Idle(SettledIdleSlot::admit(
                    self.zone_slot(),
                )?))
            }
            CarrierRunExit::FaultDoorbellWord(first) => {
                let lane_exited = self
                    .idle_exits
                    .fetch_add(1, Ordering::AcqRel)
                    .checked_add(1)
                    .ok_or_else(|| TrapError::Hypervisor("KVM exit count overflow".into()))?;
                if lane_exited > self.max_idle_exits {
                    return Err(TrapError::Hypervisor(
                        "idle KVM lane guest exit budget exceeded".into(),
                    ));
                }
                let exited = self
                    .total_exits
                    .fetch_add(1, Ordering::AcqRel)
                    .checked_add(1)
                    .ok_or_else(|| TrapError::Hypervisor("KVM total exit count overflow".into()))?;
                // The record's later words are separate entries, each armed
                // on its own: retire the idle arm first, because the CPU holds
                // one live arm at a time.
                self.idle_armed = None;
                let record = self.physical.capture_idle_peer_fault_record(first)?;
                self.publish_exit(InitialProcessExit::Fault {
                    record,
                    exits: exited,
                })?;
                Ok(GuestIdleExit::Unsupported)
            }
            CarrierRunExit::Halt => Ok(GuestIdleExit::Unsupported),
            // The production CPL0 lane exposes no zone slot to the host yet,
            // so this admission has nothing to check; routing a kick that
            // stops a native record on the idle peer to the CPL0 scheduler
            // boundary, and exposing the peer's slot, is seam #925.
            CarrierRunExit::Kick => Ok(GuestIdleExit::Idle(SettledIdleSlot::admit(
                self.zone_slot(),
            )?)),
            other => Err(TrapError::Hypervisor(format!(
                "idle CPL0 peer needs a host task handback: {other:?}"
            ))),
        }
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> Drop for Cpl0PersistentExecutor<M, Mem> {
    fn drop(&mut self) {
        if !self.completion_sent {
            let _ = self
                .completed
                .send(Err("CPL0 worker stopped before terminal guest exit".into()));
        }
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> PersistentExecutor for Cpl0PersistentExecutor<M, Mem> {
    type TaskBinding = Cpl0TaskBinding;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        let state = task.validate_for_load()?;
        let carrick_hal::threaded::GuestCpuState::X86_64V1(cpu) = &state.cpu else {
            return Err(TrapError::Hypervisor(
                "KVM load received non-x86 CPU".into(),
            ));
        };
        let arch =
            X86ArchContext::new(task.binding().arch(), cpu.as_ref().clone()).map_err(|error| {
                TrapError::Hypervisor(format!("KVM task image binding at load: {error}"))
            })?;
        self.physical.cpu_mut().load(arch).map_err(|error| {
            TrapError::Hypervisor(format!("KVM physical CPU restore at load: {error}"))
        })?;
        {
            let stack = task
                .binding()
                .kernel_stack
                .lock()
                .map_err(|_| TrapError::Hypervisor("KVM task stack custody poisoned".into()))?;
            if let Some(snapshot) = stack.as_ref() {
                self.physical
                    .restore_kernel_stack(task.binding().arch().task(), snapshot)?;
            }
        }
        self.task = Some(task.binding().arch().task());
        self.loaded_generation = Some(task.generation());
        self.binding = Some(Arc::clone(task.binding()));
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
        let slot = self
            .physical
            .physical_slot()
            .ok_or_else(|| TrapError::Hypervisor("KVM executor has no physical slot".into()))?;
        ExactHardwareKick::new(
            Box::new(self.idle_kick.clone()),
            u64::from(slot.raw()),
            super::current_owner_thread_port(),
        )
    }

    /// Follow the loaded run root to its `execve` successor. The directory
    /// already published the successor's record and the predecessor gave up
    /// its terminal role; the physical CPU custody, the carrier's root
    /// binding and forward leader rule, and this executor's root binding and
    /// loaded task all move to the successor together, or none does.
    fn retarget_loaded_task(
        &mut self,
        retarget: LoadedExecRetarget<Self::TaskBinding>,
    ) -> Result<(), TrapError> {
        let LoadedExecRetarget {
            predecessor: predecessor_generation,
            successor,
            successor_generation,
        } = retarget;
        let predecessor = self
            .binding
            .clone()
            .ok_or_else(|| TrapError::Hypervisor("CPL0 exec retarget has no loaded task".into()))?;
        if self.task != Some(predecessor.arch().task())
            || self.loaded_generation != Some(predecessor_generation)
        {
            return Err(TrapError::Hypervisor(
                "CPL0 exec retarget lost its loaded predecessor".into(),
            ));
        }
        if !predecessor.is_exec_transferred() || successor.is_exec_transferred() {
            return Err(TrapError::Hypervisor(
                "CPL0 exec retarget requires a transferred predecessor and a live successor".into(),
            ));
        }
        let root = Arc::clone(&self.root_binding);
        let physical = &mut self.physical;
        root.replace_exec(&predecessor, Arc::clone(&successor), || {
            physical.retarget_root_exec(
                predecessor.arch(),
                successor.arch(),
                successor.thread.serial.raw(),
            )
        })?;
        self.task = Some(successor.arch().task());
        self.loaded_generation = Some(successor_generation);
        self.binding = Some(successor);
        Ok(())
    }

    fn save(
        &mut self,
        mut lease: ThreadExecutionLease,
    ) -> Result<SavedRunnable, ExecutorSaveError> {
        let task = match self.task.take() {
            Some(task) => task,
            None => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor("KVM save without task".into()),
                    lease,
                ));
            }
        };
        self.loaded_generation = None;
        if carrick_hal::vcpu_run::current_shutdown_requested() {
            if let Err(error) = self.physical.cpu_mut().reset_for_shutdown(task) {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor(format!("KVM shutdown detach: {error}")),
                    lease,
                ));
            }
            self.binding = None;
            return Ok(SavedRunnable::new(lease));
        }
        let stack = match self.physical.save_kernel_stack(task) {
            Ok(stack) => stack,
            Err(error) => return Err(ExecutorSaveError::new(error, lease)),
        };
        let saved = match self.physical.cpu_mut().save_and_detach(task) {
            Ok(saved) => saved,
            Err(error) => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor(format!("KVM save and detach: {error}")),
                    lease,
                ));
            }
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
            cpu: GuestCpuState::X86_64V1(Arc::new(saved.state().clone())),
            mm,
            asid_generation,
        }) {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor(error.to_string()),
                lease,
            ));
        }
        match self
            .binding
            .as_ref()
            .and_then(|binding| binding.kernel_stack.lock().ok())
        {
            Some(mut owned) => *owned = stack,
            None => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor("KVM task stack custody poisoned".into()),
                    lease,
                ));
            }
        }
        self.binding = None;
        Ok(SavedRunnable::new(lease))
    }

    fn invalidate_asid(
        &mut self,
        _generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        Ok(())
    }
    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        if self.physical.is_idle_peer_slot() {
            self.physical.audit_unloaded_peer()
        } else {
            self.physical.cpu_mut().audit_idle()
        }
    }
    fn destroy(mut self) -> Result<(), TrapError> {
        self.audit_boundary()
    }

    fn has_physical_idle_lane(&self) -> bool {
        self.physical.is_idle_peer_slot()
    }

    fn arm_guest_idle(&mut self) -> Result<(), TrapError> {
        #[cfg(feature = "kvm-pool-test-control")]
        if self.injected_death == Some(crate::prepare::KvmInjectedExecutorDeath::IdlePeerFirstIdle)
            && self.physical.is_idle_peer_slot()
        {
            return Err(TrapError::Hypervisor(
                "injected executor death at the idle peer's first guest idle".into(),
            ));
        }
        // Retire an earlier token first: its drop must not land after the
        // new arm.
        self.idle_armed = None;
        #[cfg(feature = "kvm-pool-test-control")]
        if self.injected_death
            == Some(crate::prepare::KvmInjectedExecutorDeath::IdlePeerUnarmedEntry)
        {
            return Ok(());
        }
        if self.physical.is_idle_peer_slot() {
            self.idle_armed = Some(self.physical.arm_idle_kick(&self.idle_kick)?);
        }
        Ok(())
    }

    fn disarm_guest_idle(&mut self) {
        self.idle_armed = None;
    }

    fn wait_in_guest(&mut self) -> Result<GuestIdleExit, TrapError> {
        let result = self.run_idle_lane();
        self.settle_lane(result)
    }
}

pub(crate) struct Cpl0TaskBinding {
    identity: TaskLoadIdentity,
    arch: GuestArchBinding,
    /// The Kernel thread this record binds. Its execution generation is the
    /// directory key's, never stored here: a preemption or park re-keys the
    /// record to the lease's successor generation (#3654).
    thread: ThreadKey,
    /// Set once when an `execve` successor takes over this binding's task.
    /// A transferred binding is stale: it refuses every saved image and
    /// cannot mint a second successor.
    exec_transferred: AtomicBool,
    kernel_binding: KernelTaskBinding,
    host_root_resources: carrick_kernel::dispatch::resources::HostRootResources,
    retained: Mutex<Option<RetainedForward>>,
    kernel_stack: Mutex<Option<KernelStackSnapshot>>,
    futex: Arc<carrick_thread::thread::FutexTable>,
}

/// The exact running guest task that may request a stopped physical forward.
/// The peer's physical slot alone carries no authority to choose a task.
struct ForwardOwner {
    thread: ThreadKey,
    generation: ExecutionGeneration,
    task: TaskIdentity,
}

impl ForwardOwner {
    fn new(thread: ThreadKey, generation: ExecutionGeneration, task: TaskIdentity) -> Self {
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
        loaded: Option<TaskIdentity>,
    ) -> Result<(), TrapError> {
        if thread != self.thread || generation != self.generation || loaded != Some(self.task) {
            return Err(TrapError::Hypervisor(
                "CPL0 forward requires the exact running task lease".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod forward_owner_tests {
    use super::*;
    use carrick_hal::guest_arch_binding::core_arch::{
        CarrierGeneration, ExecutionGeneration as ArchExecutionGeneration, TaskSerial,
    };
    use std::num::NonZeroU64;

    #[test]
    fn host_readiness_capture_has_no_guest_syscall_number() {
        let request = ForwardRequest::HostReadiness(HostReadinessRequest {
            address: 0x1000,
            count: 1,
            deadline: None,
            sig_mask: carrick_abi::WaitSigMask::NONE,
        });
        assert!(request.syscall().is_none());
        assert_eq!(
            carrick_kernel::kernel::continuation::BlockedContinuationRequest::from(request)
                .restart_class(),
            carrick_kernel::kernel::continuation::RestartClass::Never
        );
    }

    #[test]
    fn forward_owner_rejects_wrong_lease_and_idle_peer() {
        let thread = ThreadKey::from_zone_identity(41, NonZeroU64::new(7).unwrap()).unwrap();
        let other = ThreadKey::from_zone_identity(42, NonZeroU64::new(8).unwrap()).unwrap();
        let task = TaskIdentity {
            carrier: CarrierGeneration::new(NonZeroU64::new(1).unwrap()),
            task: TaskSerial::new(NonZeroU64::new(41).unwrap()),
            execution: ArchExecutionGeneration::new(NonZeroU64::new(3).unwrap()),
        };
        let owner = ForwardOwner::new(thread, ExecutionGeneration::from_raw(3), task);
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

impl Cpl0TaskBinding {
    pub(crate) fn new(
        context: &KernelContext,
        state: &MigratableTaskState,
        arch: GuestArchBinding,
        generation: ExecutionGeneration,
    ) -> Result<Self, TrapError> {
        let identity = TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::X86_64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: state.asid_generation,
        };
        if state.mm != identity.mm
            || state.cpu.guest_abi() != identity.abi
            || state.cpu.version() != identity.version
        {
            return Err(TrapError::Hypervisor(
                "CPL0 task binding differs from the issued kernel root".to_owned(),
            ));
        }
        // At boot the ring's root thread and the Kernel's root thread both
        // start at the initial execution generation.
        if arch.task().execution.raw().get() != generation.raw() {
            return Err(TrapError::Hypervisor(
                "CPL0 task binding differs from the issued kernel root".to_owned(),
            ));
        }
        let binding = Self::issue(context, identity, arch)?;
        binding.validate_task_state(state)?;
        Ok(binding)
    }

    /// The binding of `context`'s task, loading `identity` through the
    /// issued x86 `arch` binding. `arch`'s execution generation is the ring
    /// thread's, which the Kernel's need not equal: exec advances the
    /// ring's, while the Kernel's successor thread starts at the initial
    /// generation (#2142), and a Kernel preemption or park advances the
    /// Kernel's alone (#3654).
    fn issue(
        context: &KernelContext,
        identity: TaskLoadIdentity,
        arch: GuestArchBinding,
    ) -> Result<Self, TrapError> {
        if identity.mm != context.shared().mm().id()
            || arch.context().mm.raw() != identity.mm.nonzero()
            || arch.context().generation.raw().get() != identity.asid_generation
            || arch.task().task.raw().get() != context.task().key().serial.raw()
        {
            return Err(TrapError::Hypervisor(
                "CPL0 task binding differs from the issued kernel root".to_owned(),
            ));
        }
        Ok(Self {
            identity,
            arch,
            thread: context.thread().key(),
            exec_transferred: AtomicBool::new(false),
            kernel_binding: context.task_binding(),
            host_root_resources: carrick_kernel::dispatch::resources::HostRootResources::capture(
                context,
            ),
            retained: Mutex::new(None),
            kernel_stack: Mutex::new(None),
            futex: Arc::new(carrick_thread::thread::FutexTable::new()),
        })
    }

    /// The binding of this task's `execve` successor: the committed
    /// `context`, its new MM/ASID `identity`, and the successor `arch`
    /// binding admitted against this one. Exec keeps the task and replaces
    /// its address space, so the successor starts with no retained forward,
    /// saved kernel stack or futex waiters.
    fn exec_successor(
        &self,
        context: &KernelContext,
        identity: TaskLoadIdentity,
        arch: GuestArchBinding,
    ) -> Result<Self, TrapError> {
        if self.is_exec_transferred()
            || identity.abi != self.identity.abi
            || identity.version != self.identity.version
            || context.task().key() != self.kernel_binding.task_key()
        {
            return Err(TrapError::Hypervisor(
                "CPL0 exec successor names another task or a stale predecessor".to_owned(),
            ));
        }
        if self
            .retained
            .lock()
            .map_err(|_| TrapError::Hypervisor("CPL0 retained frame poisoned".into()))?
            .is_some()
        {
            return Err(TrapError::Hypervisor(
                "CPL0 exec predecessor still retains a blocked forward".to_owned(),
            ));
        }
        Self::issue(context, identity, self.arch.exec_successor(arch)?)
    }

    fn is_exec_transferred(&self) -> bool {
        self.exec_transferred.load(Ordering::Acquire)
    }

    pub(crate) const fn arch(&self) -> GuestArchBinding {
        self.arch
    }

    pub(crate) fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
        &self.futex
    }

    pub(crate) fn fresh_context(&self) -> Result<KernelContext, TrapError> {
        self.kernel_binding
            .capture(self.thread.tid)
            .map_err(|error| {
                TrapError::Hypervisor(format!("CPL0 task binding became stale: {error}"))
            })
    }
}

impl PersistentTaskBinding for Cpl0TaskBinding {
    fn load_identity(&self) -> TaskLoadIdentity {
        self.identity
    }

    fn validate_task_state(&self, state: &MigratableTaskState) -> Result<(), TrapError> {
        if self.is_exec_transferred() {
            return Err(TrapError::Hypervisor(
                "CPL0 binding was transferred to its exec successor".to_owned(),
            ));
        }
        let GuestCpuState::X86_64V1(cpu) = &state.cpu else {
            return Err(TrapError::Hypervisor(
                "CPL0 binding received a non-x86 saved CPU".to_owned(),
            ));
        };
        if state.mm != self.identity.mm
            || state.asid_generation != self.identity.asid_generation
            || cpu.mm_generation() != state.mm.raw()
            || cpu.asid_generation() != state.asid_generation
        {
            return Err(TrapError::Hypervisor(
                "CPL0 binding rejected saved MM or generation".to_owned(),
            ));
        }
        self.arch.validate_x86(cpu)
    }

    fn mark_exec_transferred(&self) -> Result<(), TrapError> {
        self.exec_transferred
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| {
                TrapError::Hypervisor(
                    "exec predecessor binding terminal role was already consumed".to_owned(),
                )
            })
    }

    /// The carrier settles an x86 exec predecessor's tables and frames at
    /// its settlement crossing (`settle_exec_predecessors`), so after the
    /// root's retarget the binding has nothing left to retire. x86 has no
    /// stage-1 root ticket.
    fn retire_detached_exec_predecessor(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, TrapError> {
        match root_ticket {
            None => Ok(None),
            Some(_) => Err(TrapError::Hypervisor(
                "CPL0 exec predecessor has no stage-1 root to retire".to_owned(),
            )),
        }
    }
}

pub(crate) type Cpl0TaskBindingDirectory = TaskBindingDirectory<Cpl0TaskBinding>;

impl TaskBindingResolver<Cpl0TaskBinding> for Cpl0TaskBindingDirectory {
    fn install_scheduler(self: &Arc<Self>, scheduler: &Arc<Scheduler>) -> Result<(), TrapError> {
        TaskBindingDirectory::install_scheduler(self, scheduler)
    }

    fn resolve(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Arc<Cpl0TaskBinding>, TrapError> {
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

    fn replace_exec(
        &self,
        scheduler: &Scheduler,
        transition: ExecBindingTransition,
    ) -> Result<ExecBindingReplacement<Cpl0TaskBinding>, TrapError> {
        self.replace_exec_with(scheduler, transition, |predecessor, successor| {
            let Some(ExecSuccessorCustody::Cpl0(arch)) = successor.custody else {
                return Err(TrapError::Hypervisor(
                    "CPL0 exec replacement requires the successor's x86 binding".to_owned(),
                ));
            };
            predecessor.exec_successor(&successor.context, successor.identity, arch)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vcpu_loop::executor::binding::ExecutionLeaseAuthoritySlot;
    use carrick_abi::{SigSet, WaitSigMask};
    use carrick_hal::ThreadId;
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
    use carrick_kernel::compat::SyscallArgs;
    use carrick_kernel::dispatch::{DispatchOutcome, FdWaitCompletion, SyscallRequest, WaitFds};
    use carrick_kernel::kernel::continuation::SignalReadinessProbe;
    use carrick_kernel::kernel::objects::ExecutorId;
    use carrick_kernel::kernel::{Kernel, KernelContext, LinuxSignal, RootBootstrap, Scheduler};
    use std::sync::Arc;

    /// Predicate witness only: a behavioural host-fd refusal needs an
    /// in-zone child that can own a host fd, tracked by #599 and #586.
    #[test]
    fn in_zone_child_host_fd_write_predicate_refuses_root_task_context() {
        assert_eq!(
            ForwardAuthority::Task.host_context_crossing(true),
            Some(HostContextCrossing::Owner { may_park: true })
        );
        assert_eq!(
            ForwardAuthority::InZoneChild.host_context_crossing(true),
            None
        );
        assert_eq!(
            ForwardAuthority::TaskMember.host_context_crossing(true),
            Some(HostContextCrossing::Member)
        );
        assert!(ForwardAuthority::TaskMember.holds_host_root_resources());
        assert!(!ForwardAuthority::InZoneChild.holds_host_root_resources());
    }

    /// #2780: a member's finished call resumes it; a call that must wait
    /// is a `Continuation` and fails closed; a process terminal is refused.
    #[test]
    fn member_crossing_splits_finished_from_waiting() {
        let finished = MemberCrossing::of(&DispatchOutcome::Returned { value: 2 }, 1);
        assert!(matches!(
            finished,
            Ok(MemberCrossing::NonBlocking(
                InitialSyscallDisposition::Return(2)
            ))
        ));
        assert!(matches!(
            finished.and_then(MemberCrossing::settle),
            Ok(ForwardDecision::Immediate(
                InitialSyscallDisposition::Return(2)
            ))
        ));
        assert!(matches!(
            MemberCrossing::of(
                &DispatchOutcome::Errno {
                    errno: carrick_abi::LINUX_EBADF
                },
                1
            ),
            Ok(MemberCrossing::NonBlocking(
                InitialSyscallDisposition::Refused(carrick_abi::LINUX_EBADF)
            ))
        ));
        let waiting = MemberCrossing::of(
            &DispatchOutcome::WaitOnFds {
                fds: WaitFds::host_readiness(Vec::new()),
                timeout: None,
                sig_mask: carrick_abi::WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            0,
        );
        assert!(matches!(waiting, Ok(MemberCrossing::Continuation)));
        assert!(matches!(
            waiting.and_then(MemberCrossing::settle),
            Err(ForwardAuthorityRefusal::BlockingWait)
        ));
        assert!(matches!(
            MemberCrossing::of(&DispatchOutcome::Exit { code: 0 }, 231),
            Err(ForwardAuthorityRefusal::HostTaskContext { native: 231 })
        ));
    }

    #[derive(Default)]
    struct IsolatedHostSignalBridge;

    impl carrick_hal::HostSignalBridge for IsolatedHostSignalBridge {
        fn claim_pending_in_for(&self, _tid: i32, _eligible: SigSet) -> bool {
            false
        }
        fn has_unblocked_pending_for(
            &self,
            _tid: i32,
            _block_mask: carrick_abi::SigBlockMask,
        ) -> bool {
            false
        }
        fn take_pending_for(&self, _tid: i32) -> i32 {
            0
        }
        fn take_pending_in_for(&self, _tid: i32, _wait_set: SigSet) -> i32 {
            0
        }
        fn publish_pending_for(&self, _tid: i32, _signum: i32) {}
        fn publish_process_signal(&self, _signum: i32) {}
        fn last_sender_for(&self, _signum: i32) -> i32 {
            0
        }
        fn raise_for_self(&self, _signum: i32) {}
        fn wake_all_waiters(&self) {}
        fn ensure_host_handler(&self, _linux_signum: i32) {}
        fn set_host_ignore(&self, _linux_signum: i32) {}
        fn set_host_default(&self, _linux_signum: i32) {}
        fn reset_routed_handlers_after_execve(&self, _ignored: SigSet) {}
        fn xsig_enqueue(
            &self,
            _target_host_pid: i32,
            _signum: i32,
            _code: i32,
            _sender_ns_pid: i32,
            _sender_uid: u32,
            _value: i64,
            _target_ns_tid: i32,
        ) -> bool {
            false
        }
        fn xsig_nudge(&self, _target_host_pid: i32) {}
        fn xsig_drain_for_self(&self) -> Vec<(i32, i32, i32, u32, i64, i32)> {
            Vec::new()
        }
        fn host_to_linux_signum(&self, host_signum: i32) -> i32 {
            host_signum
        }
        fn linux_to_host_signum(&self, linux_signum: i32) -> i32 {
            linux_signum
        }
    }

    fn bootstrap(pid: i32) -> (Arc<Kernel>, KernelContext) {
        let input = RootBootstrap::for_one_task_adapter(
            pid,
            ThreadId::synthetic_for_tests(pid),
            "kvm continuation test".to_owned(),
            None,
            Arc::new(IsolatedHostSignalBridge),
        )
        .expect("bootstrap input");
        Kernel::bootstrap_root(input).expect("kernel")
    }

    fn make_x86_state(context: &KernelContext) -> MigratableTaskState {
        let root = RootGpa::page_aligned(FrameGpa::new(0x7000)).expect("aligned root");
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
            1,
            vec![0; X86_TASK_XSAVE_LEN],
            resume.to_vec(),
        )
        .expect("valid x86 state");
        MigratableTaskState {
            cpu: GuestCpuState::from_x86_64_v1(cpu).expect("saved x86 CPU"),
            mm: context.shared().mm().id(),
            asid_generation: 1,
        }
    }

    fn make_x86_binding(
        context: &KernelContext,
        state: &MigratableTaskState,
    ) -> Arc<Cpl0TaskBinding> {
        let nonzero = |raw| std::num::NonZeroU64::new(raw).expect("nonzero identity");
        let root = RootGpa::page_aligned(FrameGpa::new(0x7000)).expect("aligned root");
        let arch = GuestArchBinding::x86(
            TaskIdentity {
                carrier: CarrierGeneration::new(nonzero(8)),
                task: TaskSerial::new(nonzero(context.task().key().serial.raw())),
                execution: ArchGeneration::new(nonzero(ExecutionGeneration::INITIAL.raw())),
            },
            AddressContext {
                root,
                mm: MmGeneration::new(context.shared().mm().id().nonzero()),
                generation: ContextGeneration::new(nonzero(1)),
            },
        );
        let binding = Cpl0TaskBinding::new(context, state, arch, ExecutionGeneration::INITIAL)
            .expect("issued KVM root binding");
        Arc::new(binding)
    }

    #[test]
    fn kvm_block_forward_pselect6_installs_temporary_signal_mask_and_binds_futex() {
        let _signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                "kvm_block_forward_pselect6_installs_temporary_signal_mask_and_binds_futex",
            );
        kvm_block_forward_pselect6_installs_temporary_signal_mask_and_binds_futex_case();
    }

    /// The witness body; the caller holds the host signal bridge.
    fn kvm_block_forward_pselect6_installs_temporary_signal_mask_and_binds_futex_case() {
        let (kernel, context) = bootstrap(14_001);
        let state = make_x86_state(&context);
        let binding = make_x86_binding(&context, &state);
        let scheduler = Arc::new(Scheduler::new(kernel));
        context
            .thread()
            .publish_initial_task_state(state)
            .expect("publish initial state");
        let lease = context
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(41))
                    .expect("transitional executor"),
            )
            .expect("claim running lease");

        let authority = ExecutionLeaseAuthoritySlot::from(Some(lease));
        let reject_descendant = |_, _| {
            Err(TrapError::Hypervisor(
                "test publishes no descendants".to_owned(),
            ))
        };
        let mut submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority,
            exec_replacement: None,
        };

        // Signal 10 (SIGUSR1) has an installed action so it is deliverable
        let signal = LinuxSignal::for_signal_number(10).expect("SIGUSR1");
        let mut action = carrick_abi::LinuxSigaction::empty();
        action.sa_handler = 0x1234;
        context.signal_authority().install_action(signal, action);
        context
            .signal_authority()
            .enqueue_thread_standard(signal, None);

        // pselect6 outcome with sigmask blocking SIGUSR1 (bit 9 set in 0-indexed mask)
        let sigmask = SigSet::from_raw(1 << 9);
        let outcome = DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(sigmask),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        };
        let request = ForwardRequest::Syscall(SyscallRequest::new(72, SyscallArgs::new([0; 6])));

        let exit = Cpl0PersistentExecutor::<
            carrick_vmm_kvm::carrier_cpu::KvmCpuIo,
            carrick_vmm_kvm::KvmVm,
        >::block_forward(&binding, &mut submission, request, outcome, None)
        .expect("block_forward");

        let ExecutorExit::BlockedContinuation { continuation, .. } = exit else {
            panic!("expected BlockedContinuation exit");
        };

        // Under Linux man-pages pselect(2):
        // "A signal that is blocked by sigmask will not interrupt pselect();
        // instead, it remains pending until the original signal mask is restored."
        //
        // 1. The thread's active blocked mask during the wait MUST equal sigmask
        assert_eq!(
            context.signal_authority().blocked(),
            sigmask,
            "pselect6 temporary sigmask must be installed into thread signal authority"
        );
        // 2. The original mask (EMPTY) must be armed for restoration on return
        assert_eq!(
            context.signal_authority().armed_restore_mask(),
            Some(SigSet::EMPTY),
            "original signal mask must be armed for restoration"
        );
        // 3. Futex table must be bound
        assert!(
            continuation.has_product_futex(),
            "blocked continuation must have private futex bound"
        );
        // 4. Because SIGUSR1 is blocked by the temporary mask, the readiness probe
        // must NOT see it as deliverable to interrupt the wait.
        let probe_event = SignalReadinessProbe::from_continuation(&continuation).event();
        assert!(
            probe_event.is_none(),
            "signal blocked by pselect6 sigmask must not interrupt the wait"
        );
    }

    #[test]
    fn kvm_block_forward_ppoll_host_readiness_installs_temporary_signal_mask_and_binds_futex() {
        let _signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                "kvm_block_forward_ppoll_host_readiness_installs_temporary_signal_mask_and_binds_futex",
            );
        kvm_block_forward_ppoll_host_readiness_installs_temporary_signal_mask_and_binds_futex_case(
        );
    }

    /// The witness body; the caller holds the host signal bridge.
    fn kvm_block_forward_ppoll_host_readiness_installs_temporary_signal_mask_and_binds_futex_case()
    {
        let (kernel, context) = bootstrap(14_002);
        let state = make_x86_state(&context);
        let binding = make_x86_binding(&context, &state);
        let scheduler = Arc::new(Scheduler::new(kernel));
        context
            .thread()
            .publish_initial_task_state(state)
            .expect("publish initial state");
        let lease = context
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(41))
                    .expect("transitional executor"),
            )
            .expect("claim running lease");

        let authority = ExecutionLeaseAuthoritySlot::from(Some(lease));
        let reject_descendant = |_, _| {
            Err(TrapError::Hypervisor(
                "test publishes no descendants".to_owned(),
            ))
        };
        let mut submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority,
            exec_replacement: None,
        };

        // Signal 10 (SIGUSR1) has an installed action so it is deliverable
        let signal = LinuxSignal::for_signal_number(10).expect("SIGUSR1");
        let mut action = carrick_abi::LinuxSigaction::empty();
        action.sa_handler = 0x1234;
        context.signal_authority().install_action(signal, action);
        context
            .signal_authority()
            .enqueue_thread_standard(signal, None);

        // ppoll HostReadiness outcome with sigmask blocking SIGUSR1
        let sigmask = SigSet::from_raw(1 << 9);
        let outcome = DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(sigmask),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        };
        let request = ForwardRequest::HostReadiness(HostReadinessRequest {
            address: 0x1000,
            count: 1,
            deadline: None,
            sig_mask: WaitSigMask::Replace(sigmask),
        });

        let exit = Cpl0PersistentExecutor::<
            carrick_vmm_kvm::carrier_cpu::KvmCpuIo,
            carrick_vmm_kvm::KvmVm,
        >::block_forward(&binding, &mut submission, request, outcome, None)
        .expect("block_forward");

        let ExecutorExit::BlockedContinuation { continuation, .. } = exit else {
            panic!("expected BlockedContinuation exit");
        };

        // 1. Temporary sigmask installed
        assert_eq!(
            context.signal_authority().blocked(),
            sigmask,
            "ppoll temporary sigmask must be installed into thread signal authority"
        );
        // 2. Armed restore mask
        assert_eq!(
            context.signal_authority().armed_restore_mask(),
            Some(SigSet::EMPTY),
            "original signal mask must be armed for restoration"
        );
        // 3. Futex table bound
        assert!(
            continuation.has_product_futex(),
            "blocked continuation must have private futex bound"
        );
        // 4. Blocked signal must not interrupt wait
        let probe_event = SignalReadinessProbe::from_continuation(&continuation).event();
        assert!(
            probe_event.is_none(),
            "signal blocked by ppoll sigmask must not interrupt the wait"
        );
    }

    #[test]
    fn host_signal_bridge_guard_isolates_unwound_process_signal_from_wait_readiness_probes() {
        let unwound = std::panic::catch_unwind(|| {
            let _signal_guard =
                crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                    "simulated_unwound_signal_test",
                );
            _signal_guard.publish_process_signal(2);
            _signal_guard.publish_pending_for(14_001, 2);
            panic!("simulated signal-publication test failure before draining bridge");
        });
        assert!(unwound.is_err());

        // One guard from here to the end: the signal this test leaks on
        // purpose stays inside its custody, so no parallel test consumes it
        // or trips over it (#3674).
        let signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                "verify_clean_after_unwind",
            );
        signal_guard.publish_process_signal(2);
        kvm_block_forward_ppoll_host_readiness_installs_temporary_signal_mask_and_binds_futex_case(
        );
        kvm_block_forward_pselect6_installs_temporary_signal_mask_and_binds_futex_case();
        // A nested guard on this thread re-enters the lease and must still
        // see the signal the wait probes left pending.
        let detected = std::panic::catch_unwind(|| {
            let _signal_guard =
                crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                    "detects_unguarded_signal_leak",
                );
        });
        assert!(
            detected.is_err(),
            "HostSignalBridgeGuard::acquire must fail loudly when a prior test leaked PROC_PENDING"
        );
        signal_guard.clear_pending();
    }
}

/// Capture the stopped host root's executable alongside its filesystem seed.
fn root_fork_seed(
    dispatcher: &Mutex<SyscallDispatcher>,
    resources: &carrick_kernel::dispatch::resources::HostRootResources,
    record: &mut carrick_core_abi::service::RootForkSeed,
) -> (
    bool,
    Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
) {
    if !resources.seed_fork(record) {
        return (false, None);
    }
    match dispatcher.lock() {
        Ok(dispatcher) => (true, dispatcher.root_executable_seed()),
        Err(_) => (false, None),
    }
}

/// Select resource authority independently from native execution custody.
fn native_host_file_server<'a>(
    dispatcher: &'a Mutex<SyscallDispatcher>,
    resources: &'a carrick_kernel::dispatch::resources::HostRootResources,
) -> impl FnMut(
    carrick_vmm_kvm::cpl0_boot::NativeHostFileCaller,
    &mut [u8],
) -> Result<
    carrick_hal::fork_stock::NativeHostFileReply,
    carrick_hal::fork_stock::NativeHostFileRefused,
> + 'a {
    move |caller, record| {
        let dispatcher = dispatcher
            .lock()
            .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
        let result = match caller.birth.origin {
            carrick_core_abi::service::ServiceOrigin::Initial => {
                dispatcher.serve_host_root_file(resources, record, Some(caller.birth.record))
            }
            carrick_core_abi::service::ServiceOrigin::Descendant => dispatcher
                .serve_native_host_file_for(record, caller.executable, caller.birth.record),
        };
        result
            .map(carrick_kernel::dispatch::native_files::NativeHostFileServed::into_reply)
            .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)
    }
}
