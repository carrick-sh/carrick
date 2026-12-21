//! The x86 CPL0 seat, task binding and exit service of the carrier
//! executor. KVM and the soft x86 CPU run through these implementors.
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{KernelContext, KernelTaskBinding, Scheduler, SubmissionAuthority};

use super::carrier::forward::{
    DeferredForwardKind, DeferredSink, ForwardAction, ForwardAuthority, ForwardAuthorityRefusal,
    ForwardBinding, ForwardClass, ForwardDecision, ForwardDisposition, ForwardHost, ForwardRequest,
    ForwardSeat, ForwardStats, GuestTerminal, HostAliasForward, HostContextCrossing,
    RetainedForwardSlot, RootBinding, SeatForwardHost, SeatForwardKind, SeatServed, StoppedSubject,
    block_bound_forward, lower_forwarded_outcome, refuse_host_file, refuse_unserved_deferred,
    resume_retained_forward, serve_seat_forward, serve_shared_futex, settle_dispatched,
    settle_shared_futex_outcome,
};
use super::carrier::{
    CarrierExecutor, CarrierSeat, CarrierSeatFactory, IsaTaskBinding, Lane, LoadedSeat,
    ParkedContextCodec, ServicedStop,
};
use crate::vcpu_loop::executor::service::{ExecutionStop, IsaLeaf, Stopped};
use crate::vcpu_loop::executor::{
    ExecBindingReplacement, ExecBindingTransition, ExecSuccessorCustody, PersistentTaskBinding,
    TaskBindingDirectory, TaskBindingResolver, TaskLoadIdentity,
};
use crate::vcpu_loop::executor::{ExecutorExit, ExecutorSubmissionContext};

#[cfg(feature = "carrier-pool-test-control")]
use super::carrier::InjectedExecutorDeath;
use crate::vcpu_loop::signal_ingress_producer::{
    HostIngressTarget, HostSignalEntryAction, HostSignalIngressProducer, cpl0_host_ingress_target,
};
use carrick_hal::x8664_arch::{SyscallNorm, X8664GuestArch};
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::core_publication::CoreReceipt;
use carrick_kernel::dispatch::{
    DispatchOutcome, FdWaitCompletion, StdioReadiness, SyscallDispatcher, SyscallRequest, WaitFds,
};
use carrick_kernel::run_result::RuntimeError;
use carrick_x86::arch_context::X86ArchContext;
use carrick_x86_cpl0_host::carrier_cpu::{
    CarrierCpuIo, CarrierRunExit, StoppedSeat, StoppedTaskExit,
};
use carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo;
use carrick_x86_cpl0_host::cpl0_boot::{
    ForwardSubject, ForwardVenue, KernelStackSnapshot, PhysicalProcessExit, ProductionCpuFactory,
    ProductionCpuLease, ProductionForwardFrame, StoppedIdleZone,
};

/// Bind the kernel-issued root and install its image before any CPU runs.
pub(crate) fn load_prepared_root<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    machine: &mut C,
    image: &carrick_mem::x86_initial_image::X86InitialImage<'_>,
    argv: &[String],
    env: &[String],
    root_context: &KernelContext,
    dispatcher: &SyscallDispatcher,
) -> Result<(), RuntimeError> {
    // Native x86_64 CPL0 carriers (both KVM and soft-x86) run x86_64 guests:
    // mark the dispatcher so arch-dependent synthetic `/proc` files such as
    // `/proc/cpuinfo` and `/proc/config.gz` report x86_64 instead of aarch64.
    dispatcher.set_native_x86_64(true);
    {
        let owner = root_context
            .kernel()
            .ipc()
            .map_err(|e| RuntimeError::Unsupported(format!("x86 IPC authority: {e:?}")))?;
        root_context
            .resources()
            .files()
            .publish_ipc(
                owner,
                carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                    machine.custody().ipc_table_map()?,
                ),
            )
            .map_err(|e| RuntimeError::Unsupported(format!("x86 IPC publication: {e:?}")))?;
    }
    root_context
        .kernel()
        .bind_initial_birth_source(machine.custody().birth_serial_source()?)
        .map_err(|error| {
            RuntimeError::Unsupported(format!("bind initial x86 carrier birth source: {error}"))
        })?;
    machine.custody_mut().bind_initial_task_identity(
        carrick_x86_cpl0_host::cpl0_boot::InitialTaskBinding {
            task: root_context.task().key(),
            mm: carrick_hal::MmGeneration::new(root_context.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(
                    root_context.thread().key().tid.raw(),
                )
                .raw(),
                serial: root_context.thread().key().serial.raw(),
                mm: 0,
                file_table: root_context.resources().files().id().raw(),
                generation: ExecutionGeneration::INITIAL.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 3,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_x86_cpl0_host::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(root_context.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(root_context.thread()),
            )
            .ok_or_else(|| {
                RuntimeError::Unsupported("x86 run root has no PID-namespace identity".into())
            })?,
        },
    )?;
    let limits = carrick_x86_cpl0_host::cpl0_boot::InitialReservationLimits {
        address: dispatcher.launch_resource_limit(carrick_abi::LinuxResource::As),
        data: dispatcher.launch_resource_limit(carrick_abi::LinuxResource::Data),
    };
    let container = root_context.task().container();
    let clock = container.clock();
    let native_realtime_delta = (!clock.is_frozen()
        && !clock.is_scaled()
        && !clock.is_deterministic()
        && carrick_kernel::vdso_policy::raw_clock_fast_path_allowed_for_debug())
    .then(|| clock.realtime_offset_ns());
    carrick_x86_cpl0_host::cpl0_boot::load_guest_mm_for_clock(
        machine,
        image,
        argv,
        env,
        limits,
        native_realtime_delta,
    )?;
    Ok(())
}

impl super::RetainedIdleSlot for StoppedIdleZone<'_> {
    fn proof_words(
        &self,
    ) -> (
        carrick_el1_abi::SlotId,
        Option<carrick_el1_abi::RecordId>,
        u64,
    ) {
        StoppedIdleZone::proof_words(self)
    }
}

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

impl InitialProcessExit {
    /// The owned exit of a process a signal ended: the one place an x86
    /// exit service builds a signaled wait status (a forward's signal death
    /// and an exec killed past its point of no return). Its core-dumped bit
    /// is `core`'s, the receipt of a core publication (#3989): a signal's
    /// core-class default action is not one, and a literal is not either.
    fn signaled(signal: u8, core: CoreReceipt, exits: usize) -> Self {
        Self::OwnedExit {
            status: carrick_personality_linux::lifecycle::LinuxWaitStatus::signaled(
                signal,
                core.core_dumped(),
            ),
            exits,
        }
    }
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

    /// #3989: a signal death this exit service publishes with no core
    /// publication carries the bare signal, whatever the signal's class
    /// (SIGSEGV and SIGSYS default to "core", SIGKILL does not).
    #[test]
    fn a_signaled_exit_without_a_core_publication_sets_no_core_bit() {
        for signal in [9_u8, 11, 31] {
            let InitialProcessExit::OwnedExit { status, exits: 3 } =
                InitialProcessExit::signaled(signal, CoreReceipt::UNPUBLISHED, 3)
            else {
                panic!("a signal death is an owned exit");
            };
            assert_eq!(status.raw(), i32::from(signal));
            assert_eq!(
                status.terminal_status(),
                Ok(carrick_sched_core::process::TerminationStatus::signaled(
                    u32::from(signal),
                    false
                ))
            );
        }
    }

    /// The ring's own published status keeps the bit the ring decided: the
    /// lowering neither adds nor drops it.
    #[test]
    fn a_ring_published_signal_keeps_its_published_core_bit() {
        for (core_dump, raw) in [(false, 11), (true, 11 | 0x80)] {
            let outcome = initial_process_exit(
                PhysicalProcessExit::Exited(
                    carrick_sched_core::process::TerminationStatus::signaled(11, core_dump),
                ),
                2,
            );
            let InitialProcessExit::OwnedExit { status, exits: 2 } = outcome else {
                panic!("a valid ring signal death is an owned exit: {outcome:?}");
            };
            assert_eq!(status.raw(), raw);
        }
    }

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

/// The x86 CPL0 lane state: a claimed production CPU running CPL0 tasks.
type Cpl0Lane<M, Mem> = Lane<ProductionCpuLease<M, Mem>, Cpl0TaskBinding>;

/// What every executor of one x86 CPL0 carrier shares to serve its stops.
pub(crate) struct Cpl0ServiceShared {
    dispatcher: Arc<Mutex<SyscallDispatcher>>,
    /// The dispatcher's host signal bridge, fixed at its construction.
    /// Read here, never through the dispatcher lock, on a lane's way back
    /// into the guest (#4233).
    host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    reporter: Arc<CompatReporter>,
    stats: Arc<ForwardStats>,
    root_binding: Arc<RootBinding<Cpl0TaskBinding>>,
    bound_host_fds: Arc<BoundHostFds>,
    #[cfg(feature = "carrier-pool-test-control")]
    off_root_kick_probe: Option<crate::prepare::KvmOffRootKickProbe>,
    #[cfg(feature = "carrier-pool-test-control")]
    inject_root_exec_fail_past_no_return: bool,
}

impl Cpl0ServiceShared {
    pub(crate) fn new(
        dispatcher: Arc<Mutex<SyscallDispatcher>>,
        reporter: Arc<CompatReporter>,
        stats: Arc<ForwardStats>,
        root_binding: Arc<Cpl0TaskBinding>,
    ) -> Result<Self, TrapError> {
        let (bound_host_fds, host_signal) = {
            let dispatcher = dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("CPL0 dispatcher poisoned".into()))?;
            (
                Arc::new(bind_stdio_readiness([
                    dispatcher.stdio_readiness(0),
                    dispatcher.stdio_readiness(1),
                    dispatcher.stdio_readiness(2),
                ])?),
                Arc::clone(&dispatcher.host_signal),
            )
        };
        Ok(Self {
            dispatcher,
            host_signal,
            reporter,
            stats,
            root_binding: Arc::new(RootBinding::new(root_binding)),
            bound_host_fds,
            #[cfg(feature = "carrier-pool-test-control")]
            off_root_kick_probe: None,
            #[cfg(feature = "carrier-pool-test-control")]
            inject_root_exec_fail_past_no_return: false,
        })
    }

    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) fn with_off_root_kick_probe(
        mut self,
        probe: Option<crate::prepare::KvmOffRootKickProbe>,
    ) -> Self {
        self.off_root_kick_probe = probe;
        self
    }

    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) fn with_root_exec_fail_past_no_return(mut self, enabled: bool) -> Self {
        self.inject_root_exec_fail_past_no_return = enabled;
        self
    }
}

/// One executor's x86 CPL0 exit service: doorbells, forwards and faults.
pub(crate) struct Cpl0ExitService<M: CarrierCpuIo, Mem: CarrierMemoryIo = M> {
    dispatcher: Arc<Mutex<SyscallDispatcher>>,
    host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    reporter: Arc<CompatReporter>,
    stats: Arc<ForwardStats>,
    root_binding: Arc<RootBinding<Cpl0TaskBinding>>,
    bound_host_fds: Arc<BoundHostFds>,
    #[cfg(feature = "carrier-pool-test-control")]
    off_root_kick: Option<OffRootKickTracker>,
    #[cfg(feature = "carrier-pool-test-control")]
    inject_root_exec_fail_past_no_return: bool,
    external_signals: HostSignalIngressProducer,
    seat: PhantomData<fn() -> (M, Mem)>,
}

/// One loaded boundary's host signal ingress.
pub(crate) struct Cpl0Ingress {
    context: KernelContext,
    target: Option<HostIngressTarget>,
    host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    #[cfg(feature = "carrier-pool-test-control")]
    armed_off_root: Option<ArmedOffRootKick>,
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo>
    CarrierExecutor<ProductionCpuLease<M, Mem>, Cpl0TaskBinding>
{
    /// The run root binding every executor's idle lane serves, for the KVM
    /// exec retarget witness.
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) fn root_binding(&self) -> Result<Arc<Cpl0TaskBinding>, TrapError> {
        self.service.root_binding.current()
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

/// What an x86 forward parks on: a guest syscall, or an x86 host readiness
/// crossing to sample again.
type Cpl0ForwardRequest = ForwardRequest<HostReadinessRequest>;
type Cpl0ForwardDecision = ForwardDecision<HostReadinessRequest>;

/// The neutral subject of the task the stopped x86 CPU authenticated.
const fn stopped_subject(subject: ForwardSubject) -> StoppedSubject {
    match subject {
        ForwardSubject::Leader => StoppedSubject::Leader,
        ForwardSubject::Member { .. } => StoppedSubject::Member,
    }
}

#[cfg(feature = "carrier-pool-test-control")]
struct ArmedOffRootKick {
    target: crate::prepare::KvmOffRootKickTarget,
    expected_root: carrick_hal::guest_arch_binding::core_arch::RootGpa,
    expected_binding: GuestArchBinding,
    expected_generation: ExecutionGeneration,
}

#[cfg(feature = "carrier-pool-test-control")]
struct OffRootKickTracker {
    probe: crate::prepare::KvmOffRootKickProbe,
    maintenance_armed: bool,
    retired_child_armed: bool,
    pending: Option<ArmedOffRootKick>,
}

#[cfg(feature = "carrier-pool-test-control")]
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

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> Cpl0ExitService<M, Mem> {
    fn host_readiness_wait(
        request: HostReadinessRequest,
        fds: Vec<(carrick_el1_abi::HostBoundFd, carrick_abi::PollEvents)>,
    ) -> Option<carrick_kernel::kernel::continuation::BlockingDispatchOutcome> {
        let ReadinessWait::Until(timeout) = request.wait(std::time::Instant::now()) else {
            return None;
        };
        match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::host_readiness(fds),
                timeout,
                sig_mask: request.sig_mask,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
        ) {
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::Blocking(blocking) => {
                Some(blocking)
            }
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::NonBlocking(_) => {
                unreachable!("WaitOnFds is always a blocking dispatch outcome")
            }
        }
    }

    #[cfg(feature = "carrier-pool-test-control")]
    fn maybe_inject_death_after_exec_seal(&self, lane: &Cpl0Lane<M, Mem>) -> Result<(), TrapError> {
        if lane.injected_death() == Some(InjectedExecutorDeath::AfterExecSealed)
            && lane
                .seat()
                .exec_owner_census()
                .is_ok_and(|census| census.sealed > census.adopted)
        {
            return Err(TrapError::Hypervisor(
                "injected executor death after exec seal".into(),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "carrier-pool-test-control")]
    fn arm_pending_off_root_kick_on_entry(
        &mut self,
        lane: &Cpl0Lane<M, Mem>,
    ) -> Result<Option<ArmedOffRootKick>, TrapError> {
        let Some(tracker) = &mut self.off_root_kick else {
            return Ok(None);
        };
        let Some(armed) = tracker.pending.take() else {
            return Ok(None);
        };
        if lane.seat().cpu().live_root()? != armed.expected_root {
            return Err(TrapError::Hypervisor(
                "off-root kick test control lost its target root before entry".into(),
            ));
        }
        carrick_hal::VcpuKickDyn::kick(lane.kick());
        Ok(Some(armed))
    }

    #[cfg(feature = "carrier-pool-test-control")]
    fn observe_off_root_kick(
        &self,
        lane: &Cpl0Lane<M, Mem>,
        task: TaskIdentity,
        armed: ArmedOffRootKick,
        stopped: &carrick_x86_cpl0_host::carrier_cpu::StoppedTaskExit,
    ) -> Result<(), TrapError> {
        let Some(tracker) = &self.off_root_kick else {
            return Ok(());
        };
        let cpu = lane.seat().cpu();
        let stopped_root = cpu.live_root()?;
        let retained_loaded_custody = cpu.loaded_binding() == Some(armed.expected_binding)
            && lane.loaded_task() == Some(armed.expected_binding.task())
            && lane.loaded_generation() == Some(armed.expected_generation)
            && lane
                .loaded_binding()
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

    #[cfg(feature = "carrier-pool-test-control")]
    fn maybe_arm_off_root_kick_after_doorbell(
        &mut self,
        lane: &Cpl0Lane<M, Mem>,
        port: u16,
        expected_binding: GuestArchBinding,
    ) -> Result<(), TrapError> {
        let Some(tracker) = &mut self.off_root_kick else {
            return Ok(());
        };
        let cpu = lane.seat().cpu();
        let live_root = cpu.live_root()?;
        let target = if port == carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT
            && tracker.probe.arm_retired_child_root
            && !tracker.retired_child_armed
        {
            // The retiring child's root keeps its binding until the MM's
            // release proves it absent from every CPU (#3249).
            if !cpu.has_child_binding(live_root)? {
                return Err(TrapError::Hypervisor(
                    "ChildRetire dropped the binding of a root CR3 still names".into(),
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
            let expected_generation = lane.loaded_generation().ok_or_else(|| {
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

    /// Serve one physical doorbell of a stopped CPU: the one arm for the
    /// loaded stop (`loaded` names its claimed task and binding) and the
    /// idle peer's stop (`None`). The runtime supplies the resource
    /// authority; the carrier authenticates execution and storage.
    fn service_doorbell(
        &self,
        lane: &mut Cpl0Lane<M, Mem>,
        loaded: Option<(TaskIdentity, &Arc<Cpl0TaskBinding>)>,
        exit: &CarrierRunExit,
    ) -> Result<Option<PhysicalProcessExit>, TrapError> {
        let CarrierRunExit::PhysicalDoorbell { port, .. } = exit else {
            return Err(TrapError::Hypervisor(
                "CPL0 doorbell service requires a doorbell exit".into(),
            ));
        };
        let root = self.root_binding.current()?;
        let (cpu, scheduler) = lane.seat_and_scheduler();
        let (seat, kernel) = match loaded {
            Some((task, binding)) => (StoppedSeat::Loaded(task), binding.kernel_binding.kernel()),
            None => (StoppedSeat::IdlePeer, scheduler.kernel()),
        };
        if *port == carrick_core_abi::service::ROOT_FORK_SEED_PORT {
            cpu.service_root_fork_seed(seat, |record| {
                root_fork_seed(&self.dispatcher, &root.host_root_resources, record)
            })?;
            return Ok(None);
        }
        let mut host_file = native_host_file_server(&self.dispatcher, &root.host_root_resources);
        cpu.service_doorbell_with_host_file(
            seat,
            exit,
            |served, doorbell| {
                carrick_kernel::el1_delegation::settle_host_work_boundary(kernel, served, doorbell);
            },
            &mut host_file,
            &mut |origin, payload| {
                crate::runtime::exec::load_native_x86_exec(&self.dispatcher, origin, payload)
            },
        )
    }

    fn service_syscall_trap(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        task: TaskIdentity,
        exited: usize,
        submission: Option<&mut ExecutorSubmissionContext<'_>>,
    ) -> Result<ExecutorExit, TrapError> {
        let binding = match lane.loaded_binding().cloned() {
            Some(binding) => binding,
            None => self.root_binding.current()?,
        };
        let binding = &binding;
        let has_submission = submission.is_some();
        let stats = &self.stats;
        let refuse = |refusal: ForwardAuthorityRefusal| -> Result<Cpl0ForwardDecision, TrapError> {
            stats.record_authority_refusal(refusal)?;
            Err(TrapError::Hypervisor(refusal.to_string()))
        };
        let mut dispatcher = self
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("KVM dispatcher poisoned".into()))?;
        // A stdio write's host sink, prepared under both guards and run only
        // after capture released custody (K1) and the dispatcher (K3) drops.
        let mut sink = DeferredSink::default();
        let (decision, token) = lane.seat_mut().capture_forward(task, |venue, frame| {
            // The stopped CPU names who asks: the bound task, a member of its
            // thread group, or an in-zone child.
            let authority = ForwardAuthority::of(
                task,
                binding.arch().task(),
                stopped_subject(venue.subject()),
            );
            // Only the bound task may park, and only on the lease this lane holds.
            let host_context = authority.host_context_crossing(has_submission);
            let can_block = host_context == Some(HostContextCrossing::Owner { may_park: true });
            if let Some((address, record)) = capture_host_file_crossing(venue, frame, stats)? {
                return Ok(Cpl0ForwardDecision::HostFile { address, record });
            }

            if frame.rax == carrick_el1_abi::HostObjectReleaseCrossing::NUMBER
                && frame.rcx == carrick_el1_abi::HostObjectReleaseCrossing::FRAME_TAG
            {
                // The carrier's stdio custody accepts only the exact
                // description it admitted at boot, once (#2820).
                venue.release_stdio(frame.rdi, frame.rsi, frame.rdx)?;
                return Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Return(
                    0,
                )));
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
                    let value = match dispatcher.prepare_stdio_bytes(stdio_fd, &bytes).into_sink() {
                        Ok(work) => sink.stash(work)?,
                        Err(value) => value,
                    };
                    return Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Return(
                        value,
                    )));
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
                        .dispatch_deferring_stdio(&kernel, request, venue, &self.reporter)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "dispatch x86 host object write: {error}"
                            ))
                        })?;
                    let outcome = sink.outcome(outcome)?;
                    let outcome = settle_shared_futex_outcome(&dispatcher, outcome);
                    return settle_dispatched(
                        outcome,
                        host_context,
                        raw.native_number.0,
                        ForwardRequest::Syscall(request),
                    )?
                    .or_else(refuse);
                }
                return Err(TrapError::Hypervisor(
                    "invalid host object write binding".into(),
                ));
            }
            if let Some(readiness) =
                match ReadinessCrossing::decode(frame, std::time::Instant::now)? {
                    ReadinessCrossing::Other => None,
                    ReadinessCrossing::Refused(errno) => {
                        return Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Refused(
                            errno,
                        )));
                    }
                    ReadinessCrossing::Request(readiness) => Some(readiness),
                }
            {
                self.stats.record(ForwardClass::Host("readiness"))?;
                return match sample_host_readiness(venue, &readiness, &self.bound_host_fds)? {
                    HostReadinessStep::Ready(value) => Ok(Cpl0ForwardDecision::Immediate(
                        ForwardDisposition::Return(value),
                    )),
                    HostReadinessStep::Wait(fds) => {
                        match Self::host_readiness_wait(readiness, fds) {
                            Some(_) if !can_block => refuse(ForwardAuthorityRefusal::BlockingWait),
                            Some(outcome) => Ok(Cpl0ForwardDecision::Blocked(
                                ForwardRequest::HostReadiness(readiness),
                                Box::new(outcome),
                            )),
                            None => Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Return(
                                0,
                            ))),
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
                    return Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Return(
                        value,
                    )));
                }
            };
            let class = crate::prepare::classify_initial_x86_forward(raw.native_number, raw.args);
            if host_context.is_none() && matches!(class, ForwardClass::Host(_)) {
                // The ring answers a fork child's unstaged crossing in ring
                // (`unclaimed_native_syscall`); one reaching here is a broken
                // invariant, never served under the root's authority.
                return refuse(ForwardAuthorityRefusal::HostTaskContext {
                    native: raw.native_number.0,
                });
            }
            self.stats.record(class)?;
            match class {
                ForwardClass::Host(_) => {}
                refusal @ ForwardClass::Refuse(_) => {
                    self.reporter
                        .record(carrick_kernel::compat::CompatEvent::partial_syscall(
                            raw.number.0,
                            format!("x86_native_{}", raw.native_number.0),
                            carrick_kernel::compat::SyscallArgs::new(raw.args),
                            format!("cpl0_{}_owner_unbound", refusal.family()),
                        ));
                    return Ok(Cpl0ForwardDecision::Immediate(ForwardDisposition::Refused(
                        carrick_abi::LINUX_ENOSYS,
                    )));
                }
            }
            // The refusal above leaves only a crossing the stopped task's
            // own host context serves.
            let Some(host_context) = host_context else {
                return refuse(ForwardAuthorityRefusal::HostTaskContext {
                    native: raw.native_number.0,
                });
            };
            let kernel = binding.fresh_context()?;
            let request = SyscallRequest::from_raw(raw).with_current_guest_sp(Some(frame.rsp));
            let outcome = dispatcher
                .dispatch_deferring_stdio(&kernel, request, venue, &self.reporter)
                .map_err(|error| TrapError::Hypervisor(format!("dispatch x86 syscall: {error}")))?;
            let outcome = sink.outcome(outcome)?;
            let outcome = settle_shared_futex_outcome(&dispatcher, outcome);
            settle_dispatched(
                outcome,
                host_context,
                raw.native_number.0,
                ForwardRequest::Syscall(request),
            )?
            .or_else(refuse)
        })?;
        let decision = match decision {
            Cpl0ForwardDecision::HostFile {
                address,
                mut record,
            } => {
                // Capture released physical custody. The shared host-file owner
                // resolves the caller's ring descriptor, never a host task fd.
                let authority = ForwardAuthority::of(
                    task,
                    binding.arch().task(),
                    stopped_subject(token.crossing().subject()),
                );
                settle_captured_host_file(
                    lane.seat_mut(),
                    task,
                    &token,
                    CapturedHostFile {
                        address,
                        record: &mut record,
                    },
                    HostFileService {
                        dispatcher: &dispatcher,
                        authority,
                        resources: &binding.host_root_resources,
                        stats: &self.stats,
                    },
                )?;
                Cpl0ForwardDecision::Immediate(ForwardDisposition::Return(0))
            }
            // A memory-model or host-alias outcome edits the stopped CPU:
            // the seat applies it, or refuses it typed (x86 has neither yet).
            Cpl0ForwardDecision::Seat(forward) => {
                let context = binding.fresh_context()?;
                Cpl0ForwardDecision::Immediate(serve_seat_forward(
                    lane.seat_mut(),
                    task,
                    SeatForwardHost {
                        dispatcher: &mut dispatcher,
                        context: &context,
                    },
                    forward,
                    &self.stats,
                )?)
            }
            Cpl0ForwardDecision::SharedFutex(shared_futex) => {
                Cpl0ForwardDecision::Immediate(serve_shared_futex(&dispatcher, shared_futex))
            }
            Cpl0ForwardDecision::ZoneFutexWait(_, _) => {
                drop(dispatcher);
                sink.unsettled()?;
                return refuse_unserved_deferred(&self.stats, DeferredForwardKind::ZoneFutexWait);
            }
            Cpl0ForwardDecision::Contention(_, _) => {
                drop(dispatcher);
                sink.unsettled()?;
                return refuse_unserved_deferred(&self.stats, DeferredForwardKind::Contention);
            }
            Cpl0ForwardDecision::OwnerCancelled(_) => {
                drop(dispatcher);
                sink.unsettled()?;
                return refuse_unserved_deferred(&self.stats, DeferredForwardKind::OwnerCancelled);
            }
            decision => decision,
        };
        drop(dispatcher);
        // No dispatcher or custody guard is held here: another CPU's forward
        // proceeds while this one blocks in a slow sink. Completion below
        // reacquires custody and authenticates the exact stopped frame.
        let decision = match decision {
            Cpl0ForwardDecision::Immediate(disposition) => {
                Cpl0ForwardDecision::Immediate(sink.run(disposition)?)
            }
            decision => {
                sink.unsettled()?;
                decision
            }
        };
        match decision {
            Cpl0ForwardDecision::HostFile { .. } => {
                return Err(TrapError::Hypervisor("unsettled host file record".into()));
            }
            Cpl0ForwardDecision::Seat(_) => {
                return Err(TrapError::Hypervisor("unsettled seat forward".into()));
            }
            Cpl0ForwardDecision::SharedFutex(_) => {
                return Err(TrapError::Hypervisor(
                    "unsettled shared futex forward".into(),
                ));
            }
            Cpl0ForwardDecision::ZoneFutexWait(_, _)
            | Cpl0ForwardDecision::Contention(_, _)
            | Cpl0ForwardDecision::OwnerCancelled(_) => {
                return Err(TrapError::Hypervisor("unsettled deferred forward".into()));
            }
            Cpl0ForwardDecision::Blocked(request, outcome) => {
                let submission = submission.ok_or_else(|| {
                    TrapError::Hypervisor(ForwardAuthorityRefusal::BlockingWait.to_string())
                })?;
                return block_bound_forward::<ProductionCpuLease<M, Mem>, _>(
                    binding.as_ref(),
                    submission,
                    request,
                    *outcome,
                    Some(token),
                );
            }
            Cpl0ForwardDecision::Immediate(disposition) => {
                match lower_forwarded_outcome(disposition) {
                    ForwardAction::Complete(value) => {
                        lane.seat_mut().complete_forward(task, token, value)?
                    }
                    // CPL0 has no host thread to retire: the retirement is
                    // refused, typed and counted, before any run-exit
                    // publication (#3958).
                    retire @ ForwardAction::RetireThread(_) => {
                        self.stats.refuse_host_thread_retirement(retire)?;
                        return Err(TrapError::Hypervisor(
                            "a settled forward kept a thread retirement".into(),
                        ));
                    }
                    ForwardAction::EndProcess(GuestTerminal::Exited(status)) => {
                        lane.publish_exit(InitialProcessExit::Exited {
                            code: status.code(),
                            exits: exited,
                        })?;
                        return Ok(ExecutorExit::Exited);
                    }
                    ForwardAction::EndProcess(GuestTerminal::Signaled(signal)) => {
                        // The dispatcher's signal death (a policy, seccomp
                        // or CPU-budget kill) captures and publishes no
                        // core, so its terminal carries no publication.
                        lane.publish_exit(InitialProcessExit::signaled(
                            signal.signum(),
                            CoreReceipt::UNPUBLISHED,
                            exited,
                        ))?;
                        return Ok(ExecutorExit::Exited);
                    }
                }
            }
        }
        // A physical peer parked after HLT may have acquired an
        // interrupt while this CPU stayed in the guest. The stopped
        // forward is the same bounded inspection point used by the
        // carrier's physical coordinator.
        lane.scheduler().poke_executor_control();
        if has_submission {
            lane.loaded_syscall_boundary()
        } else {
            Ok(ExecutorExit::Syscall)
        }
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> CarrierSeatFactory for ProductionCpuFactory<M, Mem> {
    type Seat = ProductionCpuLease<M, Mem>;

    fn claim(&self, slot: usize) -> Result<Self::Seat, TrapError> {
        ProductionCpuFactory::claim(self, slot)
    }
}

impl super::carrier::EntryReleaseSource for Arc<carrick_x86_cpl0_host::cpl0_boot::FileExecution> {
    fn revision(&self) -> super::carrier::EntryReleaseRevision {
        super::carrier::EntryReleaseRevision::new(self.release_revision())
    }

    fn retain_wait(
        &self,
        observed: super::carrier::EntryReleaseRevision,
    ) -> super::carrier::EntryWait {
        let source = Arc::clone(self);
        super::carrier::EntryWait::new(move |wake| source.enroll_release(observed.raw(), wake))
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> CarrierSeat for ProductionCpuLease<M, Mem> {
    type TaskId = TaskIdentity;
    type Cpu = M;
    type Factory = ProductionCpuFactory<M, Mem>;
    type Stopped = StoppedTaskExit;
    type IdleStopped = CarrierRunExit;

    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        ProductionCpuLease::physical_slot(self)
    }

    /// The x86 lease classifies both leader identity (#2962) and the stopped
    /// CPL0 stack identity (#2991: TSS RSP0 fault stack, IST stack, swapgs
    /// prologue/epilogue) so transient non-saveable windows defer and enrol a
    /// reschedule kick instead of migrating off a per-CPU fault stack.
    fn leader_save_point(
        &self,
        task: TaskIdentity,
    ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
        ProductionCpuLease::leader_save_point(self, task)
    }

    fn enrol_deferred_reschedule_kick(
        &mut self,
        task: TaskIdentity,
        reason: carrick_hal::carrier::stop::TransientSaveReason,
    ) -> Result<(), TrapError> {
        ProductionCpuLease::enrol_deferred_reschedule_kick(self, task, reason)
    }

    fn prepare_entry(&mut self) -> Result<(), TrapError> {
        self.publish_retained_slots()
    }

    fn arm_loaded_kick(
        &mut self,
        task: TaskIdentity,
        kick: &M::Kick,
    ) -> Result<carrick_hal::ArmedKick<M>, TrapError> {
        ProductionCpuLease::arm_loaded_kick(self, task, kick)
    }

    fn entry_release_source(&self) -> Option<&dyn super::carrier::EntryReleaseSource> {
        Some(self.file_execution())
    }

    fn run_loaded(
        &mut self,
        task: TaskIdentity,
        armed: &carrick_hal::ArmedKick<M>,
    ) -> Result<StoppedTaskExit, TrapError> {
        self.cpu_mut()
            .run_loaded(task, armed)
            .map_err(|error| match error {
                TrapError::ExecutionAdmissionBusy => error,
                other => TrapError::Hypervisor(format!("CPL0 stopped run boundary: {other}")),
            })
    }

    fn reset_for_shutdown(&mut self, task: TaskIdentity) -> Result<(), TrapError> {
        self.cpu_mut().reset_for_shutdown(task)
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        if ProductionCpuLease::is_idle_peer_slot(self) {
            self.audit_unloaded_peer()
        } else {
            self.cpu_mut().audit_idle()
        }
    }

    /// The M1 idle peer: physical CPU 1 waits in the ring while unloaded.
    fn is_idle_peer_slot(&self) -> bool {
        ProductionCpuLease::is_idle_peer_slot(self)
    }

    fn idle_proof_source(&self) -> Result<super::IdleProofSource<'_>, TrapError> {
        Ok(super::IdleProofSource::Retained(Box::new(
            self.stopped_idle_zone()?,
        )))
    }

    fn arm_idle_kick(&mut self, kick: &M::Kick) -> Result<carrick_hal::ArmedKick<M>, TrapError> {
        ProductionCpuLease::arm_idle_kick(self, kick)
    }

    fn run_idle_peer(
        &mut self,
        armed: &carrick_hal::ArmedKick<M>,
    ) -> Result<CarrierRunExit, TrapError> {
        ProductionCpuLease::run_idle_peer(self, armed)
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> IsaTaskBinding<ProductionCpuLease<M, Mem>>
    for Cpl0TaskBinding
{
    type Service = Cpl0ExitService<M, Mem>;
    /// The task's CPL0 kernel stack, saved beside its register image.
    type SavedSide = Option<KernelStackSnapshot>;

    fn task(&self) -> TaskIdentity {
        self.arch.task()
    }

    fn thread(&self) -> ThreadKey {
        self.thread
    }

    fn is_exec_transferred(&self) -> bool {
        Cpl0TaskBinding::is_exec_transferred(self)
    }

    fn load_image(
        &self,
        seat: &mut ProductionCpuLease<M, Mem>,
        _lease: &ThreadExecutionLease,
        state: &MigratableTaskState,
    ) -> Result<(), TrapError> {
        let carrick_hal::threaded::GuestCpuState::X86_64V1(cpu) = &state.cpu else {
            return Err(TrapError::Hypervisor(
                "KVM load received non-x86 CPU".into(),
            ));
        };
        let arch = X86ArchContext::new(self.arch(), cpu.as_ref().clone()).map_err(|error| {
            TrapError::Hypervisor(format!("KVM task image binding at load: {error}"))
        })?;
        seat.cpu_mut().load(arch).map_err(|error| {
            TrapError::Hypervisor(format!("KVM physical CPU restore at load: {error}"))
        })?;
        let stack = self
            .kernel_stack
            .lock()
            .map_err(|_| TrapError::Hypervisor("KVM task stack custody poisoned".into()))?;
        if let Some(snapshot) = stack.as_ref() {
            seat.restore_kernel_stack(self.arch().task(), snapshot)?;
        }
        Ok(())
    }

    fn save_image(
        &self,
        seat: &mut ProductionCpuLease<M, Mem>,
        task: TaskIdentity,
    ) -> Result<(GuestCpuState, Self::SavedSide), TrapError> {
        let stack = seat.save_kernel_stack(task)?;
        let saved = seat
            .cpu_mut()
            .save_and_detach(task)
            .map_err(|error| TrapError::Hypervisor(format!("KVM save and detach: {error}")))?;
        Ok((
            GuestCpuState::X86_64V1(Arc::new(saved.state().clone())),
            stack,
        ))
    }

    fn commit_saved(&self, side: Self::SavedSide) -> Result<(), TrapError> {
        *self
            .kernel_stack
            .lock()
            .map_err(|_| TrapError::Hypervisor("KVM task stack custody poisoned".into()))? = side;
        Ok(())
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> ForwardSeat for ProductionCpuLease<M, Mem> {
    type Frame = ProductionForwardFrame;
    type Venue<'a> = ForwardVenue<'a, M, Mem>;

    fn complete_forward(
        &mut self,
        task: TaskIdentity,
        frame: ProductionForwardFrame,
        value: i64,
    ) -> Result<(), TrapError> {
        ProductionCpuLease::complete_forward(self, task, frame, value)
    }

    fn with_retained_forward<R>(
        &mut self,
        task: TaskIdentity,
        frame: &ProductionForwardFrame,
        service: impl FnOnce(&mut ForwardVenue<'_, M, Mem>) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        ProductionCpuLease::with_retained_forward(self, task, frame, service)
    }

    /// x86 has no memory-ordering register to switch: `PR_SET_MEM_MODEL` is
    /// Rosetta's AArch64 TSO toggle. A typed refusal until x86 needs it
    /// (#3631 seam).
    fn set_memory_model(
        &mut self,
        _task: TaskIdentity,
        _tso: bool,
    ) -> Result<SeatServed, TrapError> {
        Ok(SeatServed::Unserved(SeatForwardKind::MemoryModel))
    }

    /// The CPL0 seat has no host-alias install yet; the alias drops its
    /// backing unclaimed (#3631 seam).
    fn map_host_alias(
        &mut self,
        _task: TaskIdentity,
        _host: SeatForwardHost<'_>,
        _alias: HostAliasForward,
    ) -> Result<SeatServed, TrapError> {
        Ok(SeatServed::Unserved(SeatForwardKind::HostAlias))
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> ForwardBinding<ProductionCpuLease<M, Mem>>
    for Cpl0TaskBinding
{
    type Readiness = HostReadinessRequest;

    fn retained(&self) -> &RetainedForwardSlot<ProductionForwardFrame, HostReadinessRequest> {
        &self.retained
    }

    fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
        Cpl0TaskBinding::futex(self)
    }

    fn fresh_context(&self) -> Result<KernelContext, TrapError> {
        Cpl0TaskBinding::fresh_context(self)
    }
}

impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> IsaLeaf<ProductionCpuLease<M, Mem>, Cpl0TaskBinding>
    for Cpl0ExitService<M, Mem>
{
    type Crossing = Option<TaskIdentity>;
    type Fault = u32;
    type Operation = CarrierRunExit;
    fn decode(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, ProductionCpuLease<M, Mem>, Cpl0TaskBinding, Cpl0Ingress>,
        >,
        stopped: Stopped<ProductionCpuLease<M, Mem>>,
    ) -> Result<ExecutionStop<Self::Crossing, u32, CarrierRunExit>, TrapError> {
        let (exit, forward_task) = match stopped {
            Stopped::Idle(stopped) => {
                // The exit the shared issuer's next verdict follows: #4010's witness
                // tells a kicked idle peer from one that left to be served.
                #[cfg(feature = "carrier-pool-test-control")]
                tracing::trace!(
                    target: "carrick::idle_stop",
                    slot_id = lane.seat().physical_slot().map_or(u64::MAX, |slot| u64::from(slot.raw())),
                    kick = matches!(stopped, CarrierRunExit::Kick),
                    stopped = ?stopped,
                    "idle CPL0 peer stopped"
                );
                (stopped, None)
            }
            Stopped::Loaded(stopped) => {
                let seat = loaded
                    .ok_or_else(|| TrapError::Hypervisor("CPL0 loaded stop lost custody".into()))?;
                // The guest may have changed its mask or dispositions during
                // this run. A forwarded wait enrolls after this boundary, so
                // its host readiness mirror must reflect the retained native
                // owner before enrollment.
                if let Some(owner) = lane.seat().loaded_ring_owner_control(seat.task)? {
                    let _ = cpl0_host_ingress_target(&seat.ingress.context, owner, seat.generation);
                }
                #[cfg(feature = "carrier-pool-test-control")]
                if let Some(armed) = seat.ingress.armed_off_root.take() {
                    self.observe_off_root_kick(lane, seat.task, armed, &stopped)?;
                }
                // A syscall trap forwards for the task the stop's snapshot
                // names.
                let forward_task = stopped
                    .state
                    .as_ref()
                    .map_or(seat.task, |state| state.binding().task());
                (stopped.exit, Some(forward_task))
            }
        };

        Ok(match exit {
            doorbell @ CarrierRunExit::PhysicalDoorbell { .. } => ExecutionStop::Carrier(doorbell),
            CarrierRunExit::SyscallTrap => ExecutionStop::Crossing(forward_task),
            CarrierRunExit::Kick => ExecutionStop::Kick,
            CarrierRunExit::FaultDoorbellWord(first) => ExecutionStop::Fault(first),
            CarrierRunExit::Halt => ExecutionStop::Halt,
            other @ CarrierRunExit::FaultException { .. } => {
                return Err(TrapError::Hypervisor(if forward_task.is_some() {
                    "unexpected KVM task exit".into()
                } else {
                    format!("idle CPL0 peer needs a host task handback: {other:?}")
                }));
            }
        })
    }
    fn crossing(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, ProductionCpuLease<M, Mem>, Cpl0TaskBinding, Cpl0Ingress>,
        >,
        frame: Self::Crossing,
    ) -> Result<ExecutorExit, TrapError> {
        match (loaded, frame) {
            (Some(seat), Some(task)) => {
                self.service_syscall_trap(lane, task, seat.exited, Some(seat.submission))
            }
            (None, None) => {
                let exited = lane.charge_idle_stop()?;
                let task = lane.seat_mut().idle_peer_task()?;
                self.service_syscall_trap(lane, task, exited, None)
            }
            _ => Err(TrapError::Hypervisor("CPL0 crossing changed venue".into())),
        }
    }
    fn fault(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, ProductionCpuLease<M, Mem>, Cpl0TaskBinding, Cpl0Ingress>,
        >,
        first: u32,
    ) -> Result<ExecutorExit, TrapError> {
        let (stopped_seat, exits) = match &loaded {
            Some(seat) => (StoppedSeat::Loaded(seat.task), seat.exited),
            None => {
                let exits = lane.charge_idle_stop()?;
                // The record's later words are separate entries, each
                // armed on its own: retire the idle arm first, because
                // the CPU holds one live arm at a time.
                lane.disarm_idle();
                (StoppedSeat::IdlePeer, exits)
            }
        };
        let record = lane.seat_mut().capture_fault_record(stopped_seat, first)?;
        lane.publish_exit(InitialProcessExit::Fault { record, exits })?;

        Ok(ExecutorExit::Exited)
    }
    fn operation(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        loaded: Option<
            LoadedSeat<'_, '_, ProductionCpuLease<M, Mem>, Cpl0TaskBinding, Cpl0Ingress>,
        >,
        doorbell: CarrierRunExit,
    ) -> Result<ServicedStop, TrapError> {
        let bound = loaded.as_ref().map(|seat| (seat.task, seat.binding));
        let status = self.service_doorbell(lane, bound, &doorbell)?;
        // Only a guest work boundary (`WORK_PORT`) or terminal exit status
        // can publish host-scheduler work here. In-zone and native-service
        // doorbells (e.g. every loopback `sendto`) already wake any host
        // waiter through the scheduler itself and any guest waiter through
        // its zone queue; poking control unconditionally sent a `tgkill` to
        // every idle peer vCPU on every crossing (#4250 / #3642).
        if loaded.is_some()
            && (status.is_some()
                || matches!(
                    doorbell,
                    CarrierRunExit::PhysicalDoorbell { port, .. }
                        if port == carrick_x86::cpl0_entry::WORK_PORT
                ))
        {
            lane.scheduler().poke_executor_control();
        }
        if let Some(status) = status {
            let exits = loaded
                .as_ref()
                .map_or_else(|| lane.total_exits(), |seat| seat.exited);
            lane.publish_exit(initial_process_exit(status, exits))?;
            return Ok(if loaded.is_some() {
                ServicedStop::Settled(ExecutorExit::Exited)
            } else {
                ServicedStop::Returned
            });
        }
        let Some(seat) = loaded else {
            #[cfg(feature = "carrier-pool-test-control")]
            self.maybe_inject_death_after_exec_seal(lane)?;
            return Ok(ServicedStop::Returned);
        };
        let Some(settled) = lane.seat_mut().take_root_exec_settlement() else {
            #[cfg(feature = "carrier-pool-test-control")]
            {
                self.maybe_inject_death_after_exec_seal(lane)?;
                if let CarrierRunExit::PhysicalDoorbell { port, .. } = &doorbell {
                    self.maybe_arm_off_root_kick_after_doorbell(lane, *port, seat.binding.arch())?;
                }
            }
            return Ok(ServicedStop::Settled(ExecutorExit::ResumeEl1));
        };
        // The run root's exec settled on this lane (#2142): its Kernel
        // half commits now, and the worker retargets the root before
        // this CPU enters the guest again.
        let killed = {
            let dispatcher = self
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("CPL0 dispatcher poisoned".into()))?;
            root_exec::serve_root_exec(
                &dispatcher,
                seat.binding,
                settled,
                seat.submission,
                #[cfg(feature = "carrier-pool-test-control")]
                self.inject_root_exec_fail_past_no_return,
            )?
        };
        let Some(killed) = killed else {
            return Ok(ServicedStop::Settled(ExecutorExit::ResumeEl1));
        };
        let signal = carrick_signal_core::policy::ExecPastNoReturn::SIGNAL;
        tracing::error!(
            target: "carrick::exec",
            cause = %killed.cause,
            "x86 root exec failed past its point of no return"
        );
        lane.publish_exit(InitialProcessExit::signaled(
            signal.number() as u8,
            killed.core,
            seat.exited,
        ))?;
        Ok(ServicedStop::Settled(ExecutorExit::Exited))
    }
}
impl<M: CarrierCpuIo, Mem: CarrierMemoryIo>
    ParkedContextCodec<ProductionCpuLease<M, Mem>, Cpl0TaskBinding> for Cpl0ExitService<M, Mem>
{
    type Shared = Cpl0ServiceShared;
    type RunExit = InitialProcessExit;
    type Ingress = Cpl0Ingress;

    fn create(shared: &Cpl0ServiceShared) -> Self {
        Self {
            dispatcher: Arc::clone(&shared.dispatcher),
            host_signal: Arc::clone(&shared.host_signal),
            reporter: Arc::clone(&shared.reporter),
            stats: Arc::clone(&shared.stats),
            root_binding: Arc::clone(&shared.root_binding),
            bound_host_fds: Arc::clone(&shared.bound_host_fds),
            #[cfg(feature = "carrier-pool-test-control")]
            off_root_kick: shared
                .off_root_kick_probe
                .clone()
                .map(OffRootKickTracker::new),
            #[cfg(feature = "carrier-pool-test-control")]
            inject_root_exec_fail_past_no_return: shared.inject_root_exec_fail_past_no_return,
            external_signals: HostSignalIngressProducer::new(),
            seat: PhantomData,
        }
    }

    fn publish_ingress(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        binding: &Arc<Cpl0TaskBinding>,
        task: TaskIdentity,
        loaded_generation: ExecutionGeneration,
    ) -> Result<Cpl0Ingress, TrapError> {
        let context = binding.fresh_context()?;
        // The ring owner's control is retained supervisor metadata here, not
        // the host thread's arena slot (#3258).
        let target = lane
            .seat()
            .loaded_ring_owner_control(task)?
            .and_then(|owner| cpl0_host_ingress_target(&context, owner, loaded_generation));
        if target.is_some()
            && !context.thread().control_slot().native_signal_owner()
            && let Ok(custody) = carrick_core::lifecycle::MemberControlCustody::retain(
                context.thread().control_slot(),
            )
        {
            custody.commit_native_signal_owner();
        }
        // Never the dispatcher lock here: a kicked stop may be inside a CPL0
        // critical section that only this entry can finish, while a peer
        // holding the dispatcher spins on that section's zone lock (#4233).
        let host_signal = Arc::clone(&self.host_signal);
        let step = self
            .external_signals
            .publish(lane.seat().signal_ingress()?, target, |tid| {
                host_signal.take_pending_event_for(tid)
            })
            .map_err(|error| TrapError::Hypervisor(format!("KVM external ingress: {error:?}")))?;
        // A publication owes this CPU a drain. A task parked in ring left
        // the CPU halted idle, where only a vector runs the ring (#3862).
        if step == carrick_kernel::signal_ingress_producer::HostIngressStep::Published {
            lane.seat().wake_for_published_ingress()?;
        }
        // Ingress can drain the host bridge into retained native pending
        // while the vCPU is stopped. Refresh host wait readiness before a
        // previously blocked continuation is sampled.
        if let Some(owner) = lane.seat().loaded_ring_owner_control(task)? {
            let _ = cpl0_host_ingress_target(&context, owner, loaded_generation);
        }
        Ok(Cpl0Ingress {
            context,
            target,
            host_signal,
            #[cfg(feature = "carrier-pool-test-control")]
            armed_off_root: None,
        })
    }

    fn resume_blocked(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        binding: &Arc<Cpl0TaskBinding>,
        task: TaskIdentity,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let host = ForwardHost {
            dispatcher: &self.dispatcher,
            reporter: &self.reporter,
            stats: &self.stats,
        };
        let bound_host_fds = &self.bound_host_fds;
        // The x86 readiness hook: a host readiness crossing whose fold left
        // it open is sampled again against the run's bound host fds.
        resume_retained_forward(
            lane,
            binding.as_ref(),
            task,
            host,
            submission,
            |venue, readiness| match sample_host_readiness(venue, &readiness, bound_host_fds)? {
                HostReadinessStep::Ready(value) => Ok(DispatchOutcome::Returned { value }),
                HostReadinessStep::Wait(fds) => Ok(Self::host_readiness_wait(readiness, fds)
                    .map(
                        carrick_kernel::kernel::continuation::BlockingDispatchOutcome::into_outcome,
                    )
                    .unwrap_or(DispatchOutcome::Returned { value: 0 })),
            },
            |_, _, _, _, _, deferred, _| refuse_unserved_deferred(&self.stats, deferred.kind()),
        )
    }

    fn signal_pending_at_entry(&self, _lane: &Cpl0Lane<M, Mem>, ingress: &Cpl0Ingress) -> bool {
        self.external_signals.entry_action(
            ingress.target,
            ingress.context.thread().registry_id(),
            ingress.host_signal.as_ref(),
        ) == HostSignalEntryAction::RepublishBeforeEntry
    }

    fn entering_loaded(
        &mut self,
        lane: &mut Cpl0Lane<M, Mem>,
        ingress: &mut Cpl0Ingress,
    ) -> Result<(), TrapError> {
        if self.external_signals.entry_action(
            ingress.target,
            ingress.context.thread().registry_id(),
            ingress.host_signal.as_ref(),
        ) == HostSignalEntryAction::MarkPendingHostWorkAndEnter
        {
            lane.seat().mark_pending_host_work()?;
        }
        #[cfg(feature = "carrier-pool-test-control")]
        {
            ingress.armed_off_root = self.arm_pending_off_root_kick_on_entry(lane)?;
        }
        Ok(())
    }

    fn retarget_loaded_exec(
        &mut self,
        seat: &mut ProductionCpuLease<M, Mem>,
        predecessor: &Arc<Cpl0TaskBinding>,
        successor: &Arc<Cpl0TaskBinding>,
    ) -> Result<(), TrapError> {
        self.root_binding
            .replace_exec(predecessor, Arc::clone(successor), || {
                seat.retarget_root_exec(
                    predecessor.arch(),
                    successor.arch(),
                    successor.thread.serial.raw(),
                )
            })
    }

    fn root_exit_terminal(
        &self,
        status: carrick_sched_core::process::TerminationStatus,
        exits: usize,
    ) -> Result<InitialProcessExit, TrapError> {
        Ok(initial_process_exit(
            PhysicalProcessExit::Exited(status),
            exits,
        ))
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
    retained: RetainedForwardSlot<ProductionForwardFrame, HostReadinessRequest>,
    kernel_stack: Mutex<Option<KernelStackSnapshot>>,
    futex: Arc<carrick_thread::thread::FutexTable>,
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
            retained: RetainedForwardSlot::default(),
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
        if self.retained.is_retained()? {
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
    use crate::vcpu_loop::executor::carrier::forward::block_forward;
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

    #[test]
    fn malformed_host_file_record_does_not_count_as_a_venue_refusal() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("root context");
        context
            .task_binding()
            .kernel()
            .ipc()
            .expect("run IPC owner");
        let resources = carrick_kernel::dispatch::resources::HostRootResources::capture(&context);
        let stats = ForwardStats::default();
        let mut malformed = [0xa5; 8];
        assert!(
            matches!(
                serve_captured_host_file(
                    &dispatcher,
                    ForwardAuthority::InZoneChild,
                    &resources,
                    &mut malformed,
                    &stats,
                ),
                Err(TrapError::Hypervisor(reason)) if reason == "host file refusal reply"
            ),
            "the refusal boundary must reject a malformed record"
        );
        assert_eq!(malformed, [0xa5; 8]);
        assert!(
            stats.snapshot().unwrap().1.is_empty(),
            "a rejected record cannot increment the host-file refusal counter"
        );
    }

    /// #3958 negative witness: a forward lowered to a host thread
    /// retirement is refused, typed and counted once, and yields nothing
    /// the carrier could publish as the run's exit; a process end beside it
    /// passes through unchanged and uncounted.
    #[test]
    fn cpl0_forward_refuses_a_host_thread_retirement_before_any_run_exit() {
        use crate::vcpu_loop::executor::carrier::forward::GuestExitStatus;
        let stats = ForwardStats::default();
        let refused = stats.refuse_host_thread_retirement(ForwardAction::RetireThread(
            GuestExitStatus::from_linux_code(5),
        ));
        let Err(TrapError::Hypervisor(message)) = refused else {
            panic!("a host thread retirement must be refused: {refused:?}");
        };
        assert_eq!(
            message,
            ForwardAuthorityRefusal::HostThreadRetirement.to_string()
        );
        let census = stats.snapshot().unwrap();
        assert_eq!(census.1, [("invariant_host_thread_retirement", 1)].into());
        assert_eq!(
            stats.authority_refusals().unwrap(),
            vec![ForwardAuthorityRefusal::HostThreadRetirement]
        );

        let ended = stats
            .refuse_host_thread_retirement(ForwardAction::EndProcess(GuestTerminal::Exited(
                GuestExitStatus::from_linux_code(7),
            )))
            .expect("a process end is the carrier's to publish");
        assert!(matches!(
            ended,
            ForwardAction::EndProcess(GuestTerminal::Exited(status)) if status.code() == 7
        ));
        assert_eq!(stats.snapshot().unwrap(), census, "only the refusal counts");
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
        let outcome = match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: None,
                sig_mask: WaitSigMask::Replace(sigmask),
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
        ) {
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::Blocking(blocking) => {
                blocking
            }
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::NonBlocking(_) => {
                unreachable!("WaitOnFds is blocking")
            }
        };
        let request = ForwardRequest::Syscall(SyscallRequest::new(72, SyscallArgs::new([0; 6])));

        let exit = block_bound_forward::<
            ProductionCpuLease<carrick_vmm_kvm::carrier_cpu::KvmCpuIo, carrick_vmm_kvm::KvmVm>,
            _,
        >(binding.as_ref(), &mut submission, request, outcome, None)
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

    /// The neutral `block_forward` parks the lease and retains the stopped
    /// frame with its request, so the resume completes the same call; a
    /// second park while one forward is retained is refused.
    #[test]
    fn block_forward_retains_the_stopped_frame_for_its_resume() {
        use crate::vcpu_loop::executor::carrier::forward::RetainedForward;
        let _signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                "block_forward_retains_the_stopped_frame_for_its_resume",
            );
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
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(42))
                    .expect("transitional executor"),
            )
            .expect("claim running lease");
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
            authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
            exec_replacement: None,
        };
        let wait = || match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: None,
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
        ) {
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::Blocking(blocking) => {
                blocking
            }
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::NonBlocking(_) => {
                unreachable!("WaitOnFds is blocking")
            }
        };
        let slot = RetainedForwardSlot::<u64, ()>::default();
        let frame = 0xa5a5_0000_0000_0001_u64;
        let exit = block_forward(
            &context,
            binding.futex(),
            &slot,
            &mut submission,
            ForwardRequest::Syscall(SyscallRequest::new(0x7_0048, SyscallArgs::new([0; 6]))),
            wait(),
            Some(frame),
        )
        .expect("block_forward");
        assert!(matches!(exit, ExecutorExit::BlockedContinuation { .. }));
        let retained = slot.take().expect("the stopped frame is retained");
        assert_eq!(retained.frame, frame);
        assert_eq!(
            retained
                .request
                .syscall()
                .expect("a syscall request")
                .number
                .0,
            0x7_0048
        );
        slot.retain(retained).expect("retain again");
        assert!(
            slot.retain(RetainedForward {
                frame: 0x5a5a_0000_0000_0002,
                request: ForwardRequest::HostReadiness(()),
            })
            .is_err(),
            "one retained forward per task"
        );
        assert_eq!(slot.take().expect("first frame").frame, frame);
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
        let outcome = match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: None,
                sig_mask: WaitSigMask::Replace(sigmask),
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
        ) {
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::Blocking(blocking) => {
                blocking
            }
            carrick_kernel::kernel::continuation::BlockingDispatchSplit::NonBlocking(_) => {
                unreachable!("WaitOnFds is blocking")
            }
        };
        let request = ForwardRequest::HostReadiness(HostReadinessRequest {
            address: 0x1000,
            count: 1,
            deadline: None,
            sig_mask: WaitSigMask::Replace(sigmask),
        });

        let exit = block_bound_forward::<
            ProductionCpuLease<carrick_vmm_kvm::carrier_cpu::KvmCpuIo, carrick_vmm_kvm::KvmVm>,
            _,
        >(binding.as_ref(), &mut submission, request, outcome, None)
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

    /// #4174 (x86 CPL0 witness): non-blocking `SharedFutexWake` and
    /// `SharedFutexRequeue` settle immediately through the shared
    /// `settle_dispatched` + `serve_shared_futex` path with real woken/requeued
    /// counts, while carrier-unserved deferred outcomes (`ZoneFutexWait`,
    /// `Contention`, `OwnerCancelled`) and unserved control outcomes (`Fork`,
    /// `Execve`, `CloneThread`, `SignalThread`, `SigReturn`) record typed
    /// `ForwardAuthorityRefusal`s instead of reaching `block_on_continuation`.
    #[test]
    fn cpl0_forward_shared_futex_and_deferred_refusal_witness() {
        use carrick_guest_mem::{HostVa, SharedFutexLocation};
        use carrick_kernel::dispatch::SharedFutexTarget;
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
        use std::sync::atomic::AtomicU32;

        let dispatcher = SyscallDispatcher::new();
        let word_from = Box::new(AtomicU32::new(1));
        let word_to = Box::new(AtomicU32::new(2));
        let from_addr = word_from.as_ref() as *const AtomicU32 as usize;
        let to_addr = word_to.as_ref() as *const AtomicU32 as usize;
        let loc_from = SharedFutexLocation::Direct {
            word: HostVa::new(from_addr),
            waiter_key: from_addr,
        };
        let loc_to = SharedFutexLocation::Direct {
            word: HostVa::new(to_addr),
            waiter_key: to_addr,
        };
        let key_from = carrick_thread::platform_futex::carrier_shared_futex_key(loc_from);
        let key_to = carrick_thread::platform_futex::carrier_shared_futex_key(loc_to);
        let owner = HostContextCrossing::Owner { may_park: true };
        let req = ForwardRequest::<HostReadinessRequest>::Syscall(SyscallRequest::new(
            carrick_abi::syscall::nr::FUTEX.raw(),
            SyscallArgs::new([0; 6]),
        ));

        // 1. SharedFutexWake settles immediately through serve_shared_futex
        //    and actually wakes a real queued shared-futex waiter (count == 1).
        let waiter_wake = dispatcher.shared_futex().table().prepare_wait(key_from);
        assert!(!dispatcher.shared_futex().table().is_woken(&waiter_wake));
        let wake_decision = settle_dispatched(
            DispatchOutcome::SharedFutexWake {
                target: SharedFutexTarget::new(loc_from, from_addr),
                count: 1,
            },
            owner,
            202,
            req,
        )
        .expect("no broken invariant")
        .expect("SharedFutexWake must not refuse");
        let Cpl0ForwardDecision::SharedFutex(shared_wake) = wake_decision else {
            panic!("SharedFutexWake must settle as Cpl0ForwardDecision::SharedFutex");
        };
        assert_eq!(
            serve_shared_futex(&dispatcher, shared_wake),
            ForwardDisposition::Return(1),
            "serve_shared_futex must wake the queued shared waiter and return 1"
        );
        assert!(dispatcher.shared_futex().table().is_woken(&waiter_wake));

        // 2. SharedFutexRequeue wakes 1 and requeues 1 waiter onto `loc_to`.
        let w1 = dispatcher.shared_futex().table().prepare_wait(key_from);
        let w2 = dispatcher.shared_futex().table().prepare_wait(key_from);
        let requeue_decision = settle_dispatched(
            DispatchOutcome::SharedFutexRequeue {
                from: SharedFutexTarget::new(loc_from, from_addr),
                to: SharedFutexTarget::new(loc_to, to_addr),
                wake: 1,
                requeue: 1,
            },
            owner,
            202,
            req,
        )
        .expect("no broken invariant")
        .expect("SharedFutexRequeue must not refuse");
        let Cpl0ForwardDecision::SharedFutex(shared_requeue) = requeue_decision else {
            panic!("SharedFutexRequeue must settle as Cpl0ForwardDecision::SharedFutex");
        };
        assert_eq!(
            serve_shared_futex(&dispatcher, shared_requeue),
            ForwardDisposition::Return(2),
            "serve_shared_futex must wake 1 + requeue 1 = 2"
        );
        assert!(dispatcher.shared_futex().table().is_woken(&w1));
        assert!(!dispatcher.shared_futex().table().is_woken(&w2));
        assert_eq!(dispatcher.shared_futex().table().wake(key_to, 1), 1);
        assert!(dispatcher.shared_futex().table().is_woken(&w2));

        // 3. Deferred EL1-zone / owner-memory outcomes refuse typed and counted
        //    on x86 CPL0 instead of reaching block_on_continuation.
        let stats = ForwardStats::default();
        for (kind, family) in [
            (
                DeferredForwardKind::ZoneFutexWait,
                "carrier_unserved_zone_futex_wait",
            ),
            (
                DeferredForwardKind::Contention,
                "carrier_unserved_contention",
            ),
            (
                DeferredForwardKind::OwnerCancelled,
                "carrier_unserved_owner_cancelled",
            ),
        ] {
            let err = refuse_unserved_deferred(&stats, kind)
                .expect_err("deferred outcome must fail closed on x86 CPL0");
            assert!(
                !err.to_string().contains("dispatch outcome is not blocking"),
                "refusal must be typed, not 'dispatch outcome is not blocking': {err}"
            );
            let (_, refusals) = stats.snapshot().expect("snapshot");
            assert_eq!(refusals.get(family).copied(), Some(1));
        }

        // 4. OwnerCancelled on settle_dispatched routes to OwnerCancelled even
        //    when may_park == false.
        let cancelled = settle_dispatched(
            DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit),
            HostContextCrossing::Owner { may_park: false },
            202,
            req,
        )
        .expect("no broken invariant")
        .expect("OwnerCancelled must not become BlockingWait");
        assert!(matches!(
            cancelled,
            Cpl0ForwardDecision::OwnerCancelled(OwnerWaitCancellation::GroupExit)
        ));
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

/// Decode a stopped CPL0 syscall frame as a host-file crossing and capture
/// its record; `None` for any other crossing. Counted once in the run census.
fn capture_host_file_crossing<M: CarrierCpuIo, Mem: CarrierMemoryIo>(
    venue: &mut ForwardVenue<'_, M, Mem>,
    frame: &carrick_x86::cpl0_entry::NativeFrame,
    stats: &ForwardStats,
) -> Result<Option<(carrick_guest_arch::KernelVa, Vec<u8>)>, TrapError> {
    if frame.rax != carrick_el1_abi::HostFileCrossing::NUMBER {
        return Ok(None);
    }
    stats.record(ForwardClass::Host("host-file"))?;
    if frame.rcx != carrick_el1_abi::HostFileCrossing::FRAME_TAG {
        return Err(TrapError::Hypervisor("host file crossing tag".into()));
    }
    let address = carrick_guest_arch::KernelVa::new(frame.rdi);
    let len = usize::try_from(frame.rsi)
        .map_err(|_| TrapError::Hypervisor("host file crossing length".into()))?;
    Ok(Some((address, venue.capture_host_file(address, len)?)))
}

/// One captured host-file record and the ring address it is copied back to.
struct CapturedHostFile<'a> {
    address: carrick_guest_arch::KernelVa,
    record: &'a mut [u8],
}

/// Who serves a captured host-file record, and the census that counts it.
struct HostFileService<'a> {
    dispatcher: &'a SyscallDispatcher,
    authority: ForwardAuthority,
    resources: &'a carrick_kernel::dispatch::resources::HostRootResources,
    stats: &'a ForwardStats,
}

/// Serve one captured host-file record and copy it back through the stopped
/// seat's retained forward. The one host-file settlement: the live trap and
/// the KVM asm harness (`fixture_capture_forward_serving_host_file`, #4029)
/// both end here.
fn settle_captured_host_file<M: CarrierCpuIo, Mem: CarrierMemoryIo>(
    seat: &mut ProductionCpuLease<M, Mem>,
    task: TaskIdentity,
    token: &ProductionForwardFrame,
    captured: CapturedHostFile<'_>,
    host: HostFileService<'_>,
) -> Result<(), TrapError> {
    let CapturedHostFile { address, record } = captured;
    let source = serve_captured_host_file(
        host.dispatcher,
        host.authority,
        host.resources,
        record,
        host.stats,
    )?;
    seat.with_retained_forward(task, token, |venue| {
        venue.complete_host_file(address, record, source, |fd| {
            host.dispatcher.admit_window_inode(fd)
        })
    })
}

/// #4029: the hand-driven KVM asm harness's forward capture, with host-file
/// (window) crossings served by the runtime's own settlement. A stopped
/// host-file crossing of `task` (a task of the process bound to `bound`) is
/// decoded, served by `dispatcher` under `resources`, copied back and
/// completed exactly as the live trap does: `Ok(None)`. Any other crossing
/// goes to `other` with its frame token, for the harness to complete.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn fixture_capture_forward_serving_host_file<M: CarrierCpuIo, Mem: CarrierMemoryIo, R>(
    seat: &mut ProductionCpuLease<M, Mem>,
    task: TaskIdentity,
    bound: TaskIdentity,
    dispatcher: &SyscallDispatcher,
    resources: &carrick_kernel::dispatch::resources::HostRootResources,
    other: impl FnOnce(
        &mut ForwardVenue<'_, M, Mem>,
        &carrick_x86::cpl0_entry::NativeFrame,
    ) -> Result<R, TrapError>,
) -> Result<Option<(R, ProductionForwardFrame)>, TrapError> {
    let stats = ForwardStats::default();
    let (captured, token) = seat.capture_forward(task, |venue, frame| {
        match capture_host_file_crossing(venue, frame, &stats)? {
            Some(host_file) => Ok(Ok(host_file)),
            None => other(venue, frame).map(Err),
        }
    })?;
    let (address, mut record) = match captured {
        Ok(host_file) => host_file,
        Err(other) => return Ok(Some((other, token))),
    };
    settle_captured_host_file(
        seat,
        task,
        &token,
        CapturedHostFile {
            address,
            record: &mut record,
        },
        HostFileService {
            dispatcher,
            authority: ForwardAuthority::of(
                task,
                bound,
                stopped_subject(token.crossing().subject()),
            ),
            resources,
            stats: &stats,
        },
    )?;
    seat.complete_forward(task, token, 0)?;
    Ok(None)
}

/// Settle a captured record after the stopped seat has released physical custody.
fn serve_captured_host_file(
    dispatcher: &SyscallDispatcher,
    authority: ForwardAuthority,
    resources: &carrick_kernel::dispatch::resources::HostRootResources,
    record: &mut [u8],
    stats: &ForwardStats,
) -> Result<Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>, TrapError> {
    if carrick_core_abi::host_file::reply(record).is_some() {
        return Ok(None);
    }
    let served = if authority.holds_host_root_resources() {
        dispatcher.serve_host_root_file(resources, record, None)
    } else {
        dispatcher.serve_native_host_file(record, None)
    };
    match served {
        Ok(served) => Ok(served.retained_source),
        Err(_) => {
            refuse_host_file(record, stats)?;
            Ok(None)
        }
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
        // A bare fd 1/2 `Write` record's host sink comes back as owned work
        // and runs only after the dispatcher guard drops (K3, #4034); the
        // physical custody was already released before this service ran.
        let (result, sink) =
            dispatcher.serve_deferring_stdio(|dispatcher| match caller.birth.origin {
                carrick_core_abi::service::ServiceOrigin::Initial => {
                    dispatcher.serve_host_root_file(resources, record, Some(caller.birth.record))
                }
                carrick_core_abi::service::ServiceOrigin::Descendant => dispatcher
                    .serve_native_host_file_for(record, caller.executable, caller.birth.record),
            });
        drop(dispatcher);
        let served = result.map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
        if let Some(sink) = sink {
            sink.settle_host_file_reply(record)
                .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
        }
        Ok(served.into_reply())
    }
}
