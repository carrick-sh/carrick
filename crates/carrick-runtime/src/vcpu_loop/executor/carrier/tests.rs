//! The neutral executor against a seat that is not x86's: its task identity
//! is a foreign type, its image is an AArch64 one, and it records every hook
//! the executor forwards. The executor under test is the production
//! [`CarrierExecutor`], driven through [`PersistentExecutor`]; only the seat,
//! the binding and the exit service are doubles, so this runs on every host.

use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};

use carrick_abi::LinuxGuestAbi;
use carrick_hal::carrier::{ArmCell, ArmedEntry, CarrierWatchdog, KickCustody};
use carrick_hal::guest_arch_binding::core_arch::CpuId;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{ArmedKick, CarrierCpu, ThreadId, TrapError};
use carrick_kernel::kernel::continuation::test_support::{bootstrap, publish};
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, ExecutorId, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::scheduler::CpuAffinity;
use carrick_kernel::kernel::{KernelContext, Scheduler};

use super::super::binding::TaskLoadIdentity;
use super::super::settlement::RunnableTask;
use super::super::tests::{enqueue_root, exit_binding, sibling, single_cpu_scheduler, vfork_child};
use super::super::{
    ExecutorExit, ExecutorSubmissionContext, IdleRootExit, PendingNativeService,
    PersistentExecutor, ReceiptLog, WorkerKick, next_runnable,
};
use super::{
    CarrierExecutor, CarrierSeat, CarrierSeatFactory, IsaTaskBinding, Lane, LoadedOwner,
    LoadedSeat, ParkedContextCodec, ServicedStop, StopSeat,
};
use crate::hvpatch::AsidGeneration;
use crate::vcpu_loop::executor::PersistentTaskBinding;

/// A task identity no x86 type can stand in for. Every value used below has
/// its top bit set, so a lane that narrowed or rebuilt it would not compare
/// equal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProbeTask(u64);

const TASK: ProbeTask = ProbeTask(0x8000_0000_0000_0041);
/// Known only to the binding: the seat never sees it except through the
/// image and the side state `save_image` returns.
const BINDING_TAG: u64 = 0x9e37_79b9_7f4a_7c15;
const SIDE_MASK: u64 = 0xa5a5_a5a5_5a5a_5a5a;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Load {
        task: ProbeTask,
        lease_thread: ThreadKey,
        lease_generation: ExecutionGeneration,
    },
    BoundCpu(Option<u32>),
    InvalidateAsid(AsidGeneration),
    Affinity(ThreadKey),
    Save {
        receiver_tag: u64,
        task: ProbeTask,
    },
    Commit(u64),
    /// The idle peer was entered: the lane refuses that entry without the
    /// armed kick it hands the seat.
    IdleEntered,
    /// The pool finished a parked native service with this kernel.
    NativeFinished(usize),
    /// The loaded task was entered.
    LoadedEntered,
}

type Log = Arc<Mutex<Vec<Event>>>;

fn record(log: &Log, event: Event) {
    log.lock().expect("probe log").push(event);
}

fn taken(log: &Log) -> Vec<Event> {
    std::mem::take(&mut *log.lock().expect("probe log"))
}

#[derive(Default)]
struct KickLatchState {
    armed: bool,
    kicked: bool,
    arm_count: usize,
    disarm_count: usize,
}

#[derive(Clone, Default)]
struct ProbeKick(Arc<(Mutex<KickLatchState>, Condvar)>);

impl ProbeKick {
    fn snapshot(&self) -> (bool, usize, usize) {
        let state = self.0.0.lock().expect("probe kick latch");
        (state.armed, state.arm_count, state.disarm_count)
    }
}

impl carrick_hal::VcpuKickDyn for ProbeKick {
    fn kick(&self) {
        let mut state = self.0.0.lock().expect("probe kick latch");
        if state.armed {
            state.kicked = true;
            self.0.1.notify_all();
        }
    }
}

struct ProbeWatchdog;

impl CarrierWatchdog for ProbeWatchdog {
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

/// A CPU with a real armed-kick latch: `run` blocks until a kick arrives
/// while armed, so a kick sent before `arm_run_kick` is lost.
///
/// It is also thread-bound, like a Hypervisor.framework vCPU (#3956): every
/// hardware call and its drop must happen on the thread that created it. So
/// every lane test that drives a `ProbeCpu` is a witness that the shared lane
/// creates, runs and retires a CPU on one worker thread, which is the
/// affinity contract an HVF `CarrierCpu` needs (`docs/design/hvf-adapter-facts-l7a.md`).
struct ProbeCpu {
    arm_cell: ArmCell,
    fail_arm: bool,
    owner: std::thread::ThreadId,
}

impl ProbeCpu {
    fn new() -> Self {
        Self {
            arm_cell: ArmCell::new(),
            fail_arm: false,
            owner: std::thread::current().id(),
        }
    }

    /// Panic if `call` runs off the creating thread.
    fn on_owner(&self, call: &str) {
        let current = std::thread::current().id();
        assert_eq!(
            current, self.owner,
            "the carrier CPU moved threads: {call} ran on {current:?}, created on {:?}",
            self.owner
        );
    }
}

impl Drop for ProbeCpu {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.on_owner("drop");
        }
    }
}

impl CarrierCpu for ProbeCpu {
    type Image = ();
    type Reg = ();
    type SysReg = ();
    type Kick = ProbeKick;
    type Watchdog = ProbeWatchdog;
    type Exit = ();

    fn for_current_thread_kick() -> ProbeKick {
        ProbeKick::default()
    }
    fn read_image(&self) -> Result<(), TrapError> {
        self.on_owner("read_image");
        Ok(())
    }
    fn write_image(&mut self, (): &()) -> Result<(), TrapError> {
        self.on_owner("write_image");
        Ok(())
    }
    fn arm_cell(&self) -> &ArmCell {
        &self.arm_cell
    }
    fn run(&mut self, entry: ArmedEntry<'_, ProbeKick>) -> Result<(), TrapError> {
        self.on_owner("run");
        let (lock, cvar) = &*entry.kick().0;
        let mut state = lock.lock().expect("probe kick latch");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !state.kicked {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(TrapError::Hypervisor("lost wakeup in idle wait".into()));
            }
            let (guard, timeout) = cvar
                .wait_timeout(state, remaining)
                .expect("probe kick condvar");
            state = guard;
            if timeout.timed_out() && !state.kicked {
                return Err(TrapError::Hypervisor("lost wakeup in idle wait".into()));
            }
        }
        Ok(())
    }
    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        self.on_owner("complete_pending_io");
        Ok(())
    }
    fn arm_run_kick(&mut self, kick: &ProbeKick, _: KickCustody) -> Result<(), TrapError> {
        self.on_owner("arm_run_kick");
        if self.fail_arm {
            return Err(TrapError::Hypervisor("probe arm refused".into()));
        }
        let mut state = kick.0.0.lock().expect("probe kick latch");
        state.armed = true;
        state.kicked = false;
        state.arm_count += 1;
        Ok(())
    }
    fn disarm_run_kick(kick: &ProbeKick, _: KickCustody) {
        let mut state = kick.0.0.lock().expect("probe kick latch");
        state.armed = false;
        state.disarm_count += 1;
    }
    fn physical_slot(&self) -> Option<CpuId> {
        None
    }
    fn get_reg(&self, (): ()) -> Result<u64, TrapError> {
        self.on_owner("get_reg");
        Ok(0)
    }
    fn read_sys_reg(&self, (): ()) -> Result<u64, TrapError> {
        self.on_owner("read_sys_reg");
        Ok(0)
    }
    fn write_sys_reg(&mut self, (): (), _: u64) -> Result<(), TrapError> {
        self.on_owner("write_sys_reg");
        Ok(())
    }
}

/// Negative control for the affinity witness: a probe CPU driven from a
/// thread other than its creator's fails, so the lane tests above would fail
/// if the lane ever moved a seat's CPU (#3956).
#[test]
#[should_panic(expected = "the carrier CPU moved threads")]
fn probe_cpu_refuses_to_run_on_a_thread_that_did_not_create_it() {
    let cpu = ProbeCpu::new();
    let moved = std::thread::spawn(move || {
        let result = cpu.read_image();
        std::mem::forget(cpu);
        result
    })
    .join();
    if let Err(panic) = moved {
        std::panic::resume_unwind(panic);
    }
}

struct ProbeSeat {
    cpu: ProbeCpu,
    log: Log,
    /// The one ASID generation this seat refuses to invalidate.
    refused_asid: Option<AsidGeneration>,
    /// Whether the hardware lost the loaded task's identity.
    hardware_drifted: bool,
    /// The EL1 zone slot this seat leases.
    zone: Option<carrick_el1_abi::SlotId>,
    /// Whether this seat is a non-zone physical idle peer slot.
    physical_idle: bool,
    /// What the next idle entry stops on; an unscripted entry is an error.
    idle: Option<ProbeIdle>,
    /// Runs once when the pool notes this seat's CPU: in the zone idle path
    /// that is after the pool's last runnable probe and its shutdown check,
    /// right before the idle entry.
    on_bound_cpu: Option<Box<dyn FnOnce() + Send>>,
    /// The idle-only verdict the next loaded stop is served as; an
    /// unscripted loaded entry is an error.
    loaded: Option<ProbeLoaded>,
}

/// An idle peer's verdict a loaded stop of the probe seat is served as.
#[derive(Debug)]
enum ProbeLoaded {
    Unsupported,
    Service,
    /// A root exit settled by its production constructor
    /// ([`IdleRootExit::settle`]) before the task was loaded.
    RootExit(IdleRootExit),
}

/// What an idle entry of the probe seat stopped on.
enum ProbeIdle {
    Idle,
    /// Enter `armed.run(&mut self.cpu)` and wait for a latched kick.
    WaitForKick,
    Service,
    RootExit(
        carrick_sched_core::process::TerminationStatus,
        carrick_core_abi::ExecutionBinding,
    ),
    /// Fail the idle entry so `wait_in_guest` returns `Err`.
    Error,
    /// Serve the idle stop as a loaded seat's exit, which the idle peer
    /// cannot yield.
    LoadedExit,
}

/// A parked native service: it records the kernel the pool finished it with.
#[derive(Debug)]
struct ProbeNative(Log);

impl PendingNativeService for ProbeNative {
    fn finish(self: Box<Self>, kernel: &carrick_kernel::kernel::Kernel) -> Result<(), TrapError> {
        record(
            &self.0,
            Event::NativeFinished(core::ptr::from_ref(kernel).addr()),
        );
        Ok(())
    }
}

struct ProbeSeats;

impl CarrierSeatFactory for ProbeSeats {
    type Seat = ProbeSeat;

    fn claim(&self, _slot: usize) -> Result<ProbeSeat, TrapError> {
        Err(TrapError::Hypervisor(
            "the probe seat is built directly".into(),
        ))
    }
}

fn no_guest<T>() -> Result<T, TrapError> {
    Err(TrapError::Hypervisor("the probe seat has no guest".into()))
}

impl CarrierSeat for ProbeSeat {
    type TaskId = ProbeTask;
    type Cpu = ProbeCpu;
    type Factory = ProbeSeats;
    type Stopped = ();
    type IdleStopped = ProbeIdle;

    fn physical_slot(&self) -> Option<CpuId> {
        None
    }
    fn leader_save_point(
        &self,
        _: ProbeTask,
    ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
        Ok(carrick_hal::carrier::stop::LeaderSavePoint::Saveable)
    }
    fn prepare_entry(&mut self) -> Result<(), TrapError> {
        Ok(())
    }
    fn arm_loaded_kick(
        &mut self,
        _: ProbeTask,
        kick: &ProbeKick,
    ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
        ArmedKick::arm(&mut self.cpu, kick)
    }
    fn run_loaded(&mut self, _: ProbeTask, _: &ArmedKick<ProbeCpu>) -> Result<(), TrapError> {
        if self.loaded.is_none() {
            return no_guest();
        }
        record(&self.log, Event::LoadedEntered);
        Ok(())
    }
    fn reset_for_shutdown(&mut self, _: ProbeTask) -> Result<(), TrapError> {
        Ok(())
    }
    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        Ok(())
    }
    fn is_idle_peer_slot(&self) -> bool {
        self.zone.is_some() || self.physical_idle
    }
    fn arm_idle_kick(&mut self, kick: &ProbeKick) -> Result<ArmedKick<ProbeCpu>, TrapError> {
        ArmedKick::arm(&mut self.cpu, kick)
    }
    fn run_idle_peer(&mut self, armed: &ArmedKick<ProbeCpu>) -> Result<ProbeIdle, TrapError> {
        record(&self.log, Event::IdleEntered);
        match self.idle.take() {
            Some(ProbeIdle::WaitForKick) => {
                armed.run(&mut self.cpu)?;
                Ok(ProbeIdle::Idle)
            }
            Some(ProbeIdle::Error) => Err(TrapError::Hypervisor("probe idle wait failed".into())),
            Some(other) => Ok(other),
            None => no_guest(),
        }
    }
    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        self.zone
    }

    fn note_bound_cpu(&mut self, cpu: Option<u32>) {
        record(&self.log, Event::BoundCpu(cpu));
        if let Some(hook) = self.on_bound_cpu.take() {
            hook();
        }
    }
    fn validate_loaded_hardware_identity(&self) -> Result<(), TrapError> {
        if self.hardware_drifted {
            return Err(TrapError::Hypervisor("probe hardware drifted".into()));
        }
        Ok(())
    }
    fn refresh_loaded_affinity(
        &mut self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        record(&self.log, Event::Affinity(thread.key()));
        Ok(())
    }
    fn invalidate_asid(&mut self, generation: AsidGeneration) -> Result<(), TrapError> {
        if self.refused_asid == Some(generation) {
            return Err(TrapError::Hypervisor("probe ASID refused".into()));
        }
        record(&self.log, Event::InvalidateAsid(generation));
        Ok(())
    }
}

struct ProbeBinding {
    identity: TaskLoadIdentity,
    thread: ThreadKey,
    log: Log,
    /// The image restored at the last load, as the seat's "hardware" state.
    loaded: Mutex<Option<GuestCpuState>>,
}

impl PersistentTaskBinding for ProbeBinding {
    fn load_identity(&self) -> TaskLoadIdentity {
        self.identity
    }

    fn validate_task_state(&self, _: &MigratableTaskState) -> Result<(), TrapError> {
        Ok(())
    }
}

impl IsaTaskBinding<ProbeSeat> for ProbeBinding {
    type Service = ProbeService;
    type SavedSide = u64;

    fn task(&self) -> ProbeTask {
        TASK
    }
    fn thread(&self) -> ThreadKey {
        self.thread
    }
    fn is_exec_transferred(&self) -> bool {
        false
    }

    fn load_image(
        &self,
        seat: &mut ProbeSeat,
        lease: &ThreadExecutionLease,
        state: &MigratableTaskState,
    ) -> Result<(), TrapError> {
        record(
            &seat.log,
            Event::Load {
                task: self.task(),
                lease_thread: lease.thread_key(),
                lease_generation: lease.generation(),
            },
        );
        *self.loaded.lock().expect("probe image") = Some(state.cpu.clone());
        Ok(())
    }

    /// The saved image carries `BINDING_TAG`, which only the receiver knows.
    fn save_image(
        &self,
        seat: &mut ProbeSeat,
        task: ProbeTask,
    ) -> Result<(GuestCpuState, u64), TrapError> {
        record(
            &seat.log,
            Event::Save {
                receiver_tag: BINDING_TAG,
                task,
            },
        );
        let loaded = self.loaded.lock().expect("probe image").take();
        let Some(GuestCpuState::Aarch64V1(image)) = loaded else {
            return Err(TrapError::Hypervisor("probe save without a load".into()));
        };
        let mut image = image.as_ref().clone();
        image.tpidr_el0 = BINDING_TAG;
        Ok((
            GuestCpuState::from_aarch64_v1(image),
            BINDING_TAG ^ SIDE_MASK,
        ))
    }

    fn commit_saved(&self, side: u64) -> Result<(), TrapError> {
        record(&self.log, Event::Commit(side));
        Ok(())
    }
}

struct ProbeService;

impl crate::vcpu_loop::executor::service::IsaLeaf<ProbeSeat, ProbeBinding> for ProbeService {
    crate::vcpu_loop::executor::service::probe_leaf!(ProbeSeat, ProbeBinding);
    fn operation(
        &mut self,
        lane: &mut Lane<ProbeSeat, ProbeBinding>,
        loaded: Option<
            crate::vcpu_loop::executor::carrier::LoadedSeat<
                '_,
                '_,
                ProbeSeat,
                ProbeBinding,
                Self::Ingress,
            >,
        >,
        op: Self::Operation,
    ) -> Result<ServicedStop, TrapError> {
        use crate::vcpu_loop::executor::service::Stopped;
        let seat = match (loaded, op) {
            (Some(l), Stopped::Loaded(stop)) => StopSeat::Loaded(l, stop),
            (None, Stopped::Idle(stop)) => StopSeat::Idle(stop),
            _ => panic!("probe changed seat"),
        };

        let stopped = match seat {
            StopSeat::Loaded(_, ()) => {
                return match lane.seat_mut().loaded.take() {
                    Some(ProbeLoaded::Unsupported) => Ok(ServicedStop::Unsupported),
                    Some(ProbeLoaded::Service) => Ok(ServicedStop::Service(Box::new(ProbeNative(
                        Arc::clone(&lane.seat().log),
                    )))),
                    Some(ProbeLoaded::RootExit(exit)) => Ok(ServicedStop::RootExit(exit)),
                    None => no_guest(),
                };
            }
            StopSeat::Idle(stopped) => stopped,
        };
        match stopped {
            ProbeIdle::Idle | ProbeIdle::WaitForKick => Ok(ServicedStop::Returned),
            ProbeIdle::Error => no_guest(),
            ProbeIdle::LoadedExit => Ok(ServicedStop::Settled(ExecutorExit::Exited)),
            ProbeIdle::Service => Ok(ServicedStop::Service(Box::new(ProbeNative(Arc::clone(
                &lane.seat().log,
            ))))),
            ProbeIdle::RootExit(status, binding) => {
                let slot = lane.seat().zone_slot().ok_or_else(|| {
                    TrapError::Hypervisor("a root exit crosses on a zone slot".into())
                })?;
                // The production constructor: the crossing's slot gives up
                // the exiting space EL1 left installed on it.
                Ok(ServicedStop::RootExit(IdleRootExit::settle(
                    slot,
                    status,
                    binding,
                    || Ok(()),
                )?))
            }
        }
    }
}
impl ParkedContextCodec<ProbeSeat, ProbeBinding> for ProbeService {
    type Shared = ();
    /// The ring's status the lane published, unchanged.
    type RunExit = carrick_sched_core::process::TerminationStatus;
    type Ingress = ();

    fn create((): &()) -> Self {
        Self
    }
    fn publish_ingress(
        &mut self,
        lane: &mut Lane<ProbeSeat, ProbeBinding>,
        _: &Arc<ProbeBinding>,
        _: ProbeTask,
        _: ExecutionGeneration,
    ) -> Result<(), TrapError> {
        if lane.seat().loaded.is_none() {
            return no_guest();
        }
        Ok(())
    }
    fn resume_blocked(
        &mut self,
        _: &mut Lane<ProbeSeat, ProbeBinding>,
        _: &Arc<ProbeBinding>,
        _: ProbeTask,
        _: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        no_guest()
    }
    fn signal_pending_at_entry(&self, _: &Lane<ProbeSeat, ProbeBinding>, (): &()) -> bool {
        false
    }
    fn retarget_loaded_exec(
        &mut self,
        _: &mut ProbeSeat,
        _: &Arc<ProbeBinding>,
        _: &Arc<ProbeBinding>,
        _successor_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    ) -> Result<(), TrapError> {
        no_guest()
    }
    fn root_exit_terminal(
        &self,
        status: carrick_sched_core::process::TerminationStatus,
        _: usize,
    ) -> Result<carrick_sched_core::process::TerminationStatus, TrapError> {
        Ok(status)
    }
}

struct Probe {
    executor: CarrierExecutor<ProbeSeat, ProbeBinding>,
    binding: Arc<ProbeBinding>,
    context: KernelContext,
    lease: ThreadExecutionLease,
    log: Log,
    /// Keeps the run's completion channel open for the executor's drop.
    _completed: mpsc::Receiver<Result<carrick_sched_core::process::TerminationStatus, String>>,
}

fn probe(pid: i32) -> Probe {
    let (kernel, context) = bootstrap(pid);
    publish(&context, 0x7100);
    let lease = context
        .thread()
        .claim_runnable(
            ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(41))
                .expect("transitional executor"),
        )
        .expect("claim the running lease");
    let mm = context.shared().mm().id();
    let log = Log::default();
    let binding = Arc::new(ProbeBinding {
        identity: TaskLoadIdentity {
            abi: LinuxGuestAbi::Aarch64,
            version: 1,
            mm,
            asid_generation: mm.raw(),
        },
        thread: context.thread().key(),
        log: Arc::clone(&log),
        loaded: Mutex::new(None),
    });
    let (executor, receiver) = executor_on(Arc::new(Scheduler::new(kernel)), &log, None, None);
    Probe {
        executor,
        binding,
        context,
        lease,
        log,
        _completed: receiver,
    }
}

/// The production executor over a probe seat that leases `zone` and whose
/// next idle entry stops on `idle`.
fn executor_on(
    scheduler: Arc<Scheduler>,
    log: &Log,
    zone: Option<carrick_el1_abi::SlotId>,
    idle: Option<ProbeIdle>,
) -> (
    CarrierExecutor<ProbeSeat, ProbeBinding>,
    mpsc::Receiver<Result<carrick_sched_core::process::TerminationStatus, String>>,
) {
    let (completed, receiver) = mpsc::channel();
    let executor = CarrierExecutor {
        lane: Lane {
            seat: ProbeSeat {
                cpu: ProbeCpu::new(),
                log: Arc::clone(log),
                refused_asid: None,
                hardware_drifted: false,
                zone,
                physical_idle: false,
                idle,
                on_bound_cpu: None,
                loaded: None,
            },
            idle_kick: ProbeKick::default(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::new(AtomicUsize::new(0)),
            idle_exits: Arc::new(AtomicUsize::new(0)),
            total_exits: Arc::new(AtomicUsize::new(0)),
            max_loaded_exits: usize::MAX,
            max_idle_exits: usize::MAX,
            scheduler,
            binding: None,
            task: None,
            loaded_generation: None,
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        service: ProbeService,
    };
    (executor, receiver)
}

fn load(probe: &mut Probe) {
    let task = RunnableTask {
        thread: probe.lease.thread_key(),
        generation: probe.lease.generation(),
        lease: &probe.lease,
        binding: Arc::clone(&probe.binding),
    };
    probe.executor.load(&task).expect("load the probe task");
}

/// Load hands the binding the lease being loaded and the lane keeps the
/// seat's own task identity, bit for bit.
#[test]
fn load_gives_the_binding_its_lease_and_keeps_the_seats_task_identity() {
    let mut probe = probe(41_701);
    assert_eq!(probe.executor.lane.loaded_task(), None);
    load(&mut probe);
    assert_eq!(
        taken(&probe.log),
        vec![Event::Load {
            task: TASK,
            lease_thread: probe.context.thread().key(),
            lease_generation: probe.lease.generation(),
        }]
    );
    assert_eq!(probe.executor.lane.loaded_task(), Some(TASK));
    assert_eq!(
        probe.executor.lane.loaded_generation(),
        Some(probe.lease.generation())
    );
    assert!(
        probe
            .executor
            .lane
            .loaded_binding()
            .is_some_and(|loaded| Arc::ptr_eq(loaded, &probe.binding))
    );
}

/// Save asks the loaded binding for the image: the lease ends up holding
/// what only that binding could produce, and the binding commits its side
/// state after the lease holds the image.
#[test]
fn save_takes_the_image_from_the_loaded_binding_and_commits_its_side_state() {
    let mut probe = probe(41_702);
    load(&mut probe);
    taken(&probe.log);
    let Probe {
        mut executor,
        binding,
        lease,
        log,
        ..
    } = probe;
    let saved = match executor.save(lease) {
        Ok(saved) => saved,
        Err(error) => panic!("save the probe task: {}", error.into_parts().0),
    };
    assert_eq!(
        taken(&log),
        vec![
            Event::Save {
                receiver_tag: BINDING_TAG,
                task: TASK,
            },
            Event::Commit(BINDING_TAG ^ SIDE_MASK),
        ]
    );
    let lease = saved.into_lease();
    let identity = binding.load_identity();
    let state = lease
        .task_state_for_restore(
            identity.abi,
            identity.version,
            identity.mm,
            identity.asid_generation,
        )
        .expect("the lease holds the saved image");
    let GuestCpuState::Aarch64V1(image) = &state.cpu else {
        panic!("the saved image is the binding's AArch64 one");
    };
    assert_eq!(image.tpidr_el0, BINDING_TAG);
    assert_eq!(executor.lane.loaded_task(), None);
    assert_eq!(executor.lane.loaded_generation(), None);
    assert!(executor.lane.loaded_binding().is_none());
}

/// A save with no loaded binding is refused before the seat is asked for an
/// image, and the lease comes back.
#[test]
fn save_without_its_loaded_binding_is_refused_and_returns_the_lease() {
    let mut probe = probe(41_703);
    load(&mut probe);
    taken(&probe.log);
    let Probe {
        mut executor,
        lease,
        log,
        ..
    } = probe;
    let generation = lease.generation();
    executor.lane.binding = None;
    let Err(error) = executor.save(lease) else {
        panic!("a save without its binding must be refused");
    };
    let (error, lease) = error.into_parts();
    assert!(
        error.to_string().contains("lost its loaded task binding"),
        "{error}"
    );
    assert_eq!(lease.generation(), generation);
    assert_eq!(taken(&log), Vec::new(), "the seat was not asked to save");
}

/// The pool's per-executor hooks reach the seat with their exact arguments,
/// and the seat's refusals come back as the executor's.
#[test]
fn pool_hooks_reach_the_seat_and_its_refusals_come_back() {
    let mut probe = probe(41_704);
    load(&mut probe);
    taken(&probe.log);
    let executor = &mut probe.executor;

    let bound = Some(0x8000_0003);
    executor.note_bound_cpu(bound);
    executor.note_bound_cpu(None);

    let stale = AsidGeneration::for_tests(0x8001, 0x8000_0000_0000_0007);
    let refused = stale.successor_for_tests();
    executor.invalidate_asid(stale).expect("invalidate");
    executor.lane.seat.refused_asid = Some(refused);
    let error = executor
        .invalidate_asid(refused)
        .expect_err("the seat's ASID refusal is the executor's");
    assert!(error.to_string().contains("probe ASID refused"), "{error}");

    executor
        .refresh_loaded_affinity(probe.context.thread())
        .expect("refresh affinity");

    assert_eq!(
        taken(&probe.log),
        vec![
            Event::BoundCpu(bound),
            Event::BoundCpu(None),
            Event::InvalidateAsid(stale),
            Event::Affinity(probe.context.thread().key()),
        ]
    );

    executor
        .validate_loaded_hardware_identity()
        .expect("the hardware carries the loaded task");
    executor.lane.seat.hardware_drifted = true;
    let error = executor
        .validate_loaded_hardware_identity()
        .expect_err("the seat's drift is the executor's");
    assert!(
        error.to_string().contains("probe hardware drifted"),
        "{error}"
    );
}

/// The loaded-owner admission compares the seat's whole task identity: two
/// that differ only in the top bit are different tasks.
#[test]
fn loaded_owner_refuses_a_task_identity_that_differs_only_in_its_top_bit() {
    let probe = probe(41_705);
    let thread = probe.context.thread().key();
    let generation = probe.lease.generation();
    let owner = LoadedOwner::new(thread, generation, TASK);
    assert!(owner.admit(thread, generation, Some(TASK)).is_ok());
    let low_bits_only = ProbeTask(TASK.0 & !(1 << 63));
    assert!(
        owner
            .admit(thread, generation, Some(low_bits_only))
            .is_err()
    );
    assert!(owner.admit(thread, generation, None).is_err());
}

/// Publish one EL1 zone for this test and drive its slot 0, as the pool
/// finds it: binds `$zone` and `$slot` (and optionally `$host_globals`).
macro_rules! test_zone {
    ($zone:ident, $slot:ident) => {
        test_zone!($zone, $slot, _host_globals);
    };
    ($zone:ident, $slot:ident, $host_globals:ident) => {
        let region = carrick_test_support::TestEl1Region::zeroed();
        let $host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = $host_globals.publish_el1_region(region.as_ptr());
        let $zone = carrick_el1_abi::zone_tables().expect("the published zone");
        let $slot = carrick_el1_abi::SlotId::new(0);
        $zone.drive($slot, 1, &carrick_sched_core::OwedPasses::new());
        $zone.publish_slot($slot, 0, Some(0), 0, &carrick_sched_core::OwedPasses::new());
    };
}

fn worker_kick() -> Arc<WorkerKick> {
    Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())))
}

/// A zone seat's executor is its slot's driver in the pool: work the
/// scheduler publishes to the zone between the pool's scan and its idle
/// enrollment is claimed by the pool's last probe, the idle peer is not
/// entered, and the arm taken for that entry is dropped again.
#[test]
fn zone_seat_claims_zone_work_published_between_the_scan_and_the_idle_enrollment() {
    test_zone!(zone, slot);
    let (kernel, a) = bootstrap(23_590);
    a.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &a, 23_591);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let destination = scheduler.register_executor(kick.clone()).unwrap();
    let origin = scheduler.register_executor(worker_kick()).unwrap();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 0x7201));
    scheduler
        .settle_blocked(
            scheduler.take(&origin).unwrap(),
            carrick_kernel::kernel::objects::BlockedReason::HostWait,
        )
        .unwrap();
    let generation = publish(&a, 0x7202);
    let control = a.thread().control_slot();
    // SAFETY: this exact live control is mapped directly in the host fixture.
    unsafe {
        control.publish_affinity_aliases(carrick_guest_arch::GuestVa::new(
            core::ptr::from_ref(control).expose_provenance() as u64,
        ));
    }
    let log = Log::default();
    let (mut executor, _completed) = executor_on(Arc::clone(&scheduler), &log, Some(slot), None);
    let publisher = Arc::clone(&scheduler);
    let publish_origin = origin.clone();
    let key = a.thread().key();
    kick.install_before_guest_idle(move || {
        assert_eq!(zone.slot(slot).queued(), 0, "the first scan saw no work");
        publisher.make_runnable(key).unwrap();
        assert_eq!(zone.slot(slot).queued(), 1, "the publication is zone-held");
        assert!(
            publisher.try_take(&publish_origin).unwrap().is_none(),
            "the host queue cannot find the zone-held row"
        );
    });
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &destination, &kick)
            .unwrap_or_else(|_| panic!("next runnable"));
        assert!(
            !taken(&log).contains(&Event::IdleEntered),
            "the zone seat slept with zone work published before its enrollment"
        );
        let running = next.expect("the last probe claims the zone-held work");
        assert_eq!(running.thread_key(), a.thread().key());
        assert_eq!(running.generation(), generation);
        assert_eq!(zone.slot(slot).queued(), 0);
        assert!(
            executor.lane.idle_armed.is_none(),
            "a probe that takes work drops the idle arm"
        );
        assert_eq!(
            executor.lane.idle_kick.snapshot(),
            (false, 1, 1),
            "the consumed probe armed once and disarmed once"
        );
        scheduler.settle_exited(running).unwrap();
    });
    executor.destroy().unwrap();
    scheduler.unregister_executor(&destination).unwrap();
    scheduler.unregister_executor(&origin).unwrap();
    drop(partner_authority);
}

/// With nothing to run, the pool enters the zone seat's idle peer, armed: the
/// lane refuses that entry without the arm. A stop that settles idle sends
/// the pool round its loop, and the arm does not outlive the wait.
#[test]
fn zone_seat_idle_entry_is_armed_and_settles_idle() {
    test_zone!(zone, slot);
    let (kernel, _root) = bootstrap(23_592);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let registration = scheduler.register_executor(kick.clone()).unwrap();
    let log = Log::default();
    let (mut executor, _completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(slot),
        Some(ProbeIdle::Idle),
    );
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
        assert!(
            matches!(next, Ok(None)),
            "an idle stop sends the pool round its loop: {:?}",
            next.as_ref().err().map(|_| "refused")
        );
    });
    assert_eq!(
        taken(&log),
        [
            Event::BoundCpu(registration.bound_cpu().map(|cpu| cpu.as_u32())),
            Event::IdleEntered
        ],
        "the idle peer was entered once, after the pool noted its CPU"
    );
    assert!(
        executor.lane.idle_armed.is_none(),
        "the idle arm does not outlive the guest wait"
    );
    assert_eq!(
        executor.lane.idle_kick.snapshot(),
        (false, 1, 1),
        "the settled idle wait armed once and disarmed once"
    );
    executor.destroy().unwrap();
    scheduler.unregister_executor(&registration).unwrap();
}

/// An idle entry that stops on a parked native service hands it to the pool,
/// which finishes it once with the scheduler's kernel.
#[test]
fn zone_seat_idle_service_is_finished_by_the_pool_with_the_schedulers_kernel() {
    test_zone!(zone, slot);
    let (kernel, _root) = bootstrap(23_593);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let registration = scheduler.register_executor(kick.clone()).unwrap();
    let log = Log::default();
    let (mut executor, _completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(slot),
        Some(ProbeIdle::Service),
    );
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
        assert!(matches!(next, Ok(None)), "a finished service is not a task");
    });
    let finished: Vec<_> = taken(&log)
        .into_iter()
        .filter(|event| matches!(event, Event::NativeFinished(_)))
        .collect();
    assert_eq!(
        finished,
        [Event::NativeFinished(
            core::ptr::from_ref(scheduler.kernel().as_ref()).addr()
        )],
        "the pool finishes the seat's service once, with its own kernel"
    );
    executor.destroy().unwrap();
    scheduler.unregister_executor(&registration).unwrap();
}

/// A loaded stop served as one of the idle peer's verdicts is refused through
/// the executor's production boundary (`run_until_boundary`): the boundary is
/// fatal, the run completes with the refusal, and the task stays loaded on the
/// seat. Each idle-only verdict is refused on its own (#4070).
#[test]
fn loaded_stop_served_as_an_idle_peer_verdict_is_refused() {
    for (pid, verdict) in [(41_731, "Unsupported"), (41_732, "Service")] {
        let mut probe = probe(pid);
        load(&mut probe);
        let Probe {
            mut executor,
            lease,
            log,
            _completed: completed,
            ..
        } = probe;
        executor.lane.seat_mut().loaded = Some(match verdict {
            "Unsupported" => ProbeLoaded::Unsupported,
            _ => ProbeLoaded::Service,
        });
        taken(&log);
        let scheduler = Arc::clone(&executor.lane.scheduler);
        let no_descendant = |_, _| -> Result<(), TrapError> { no_guest() };
        let mut submission = ExecutorSubmissionContext {
            scheduler: &scheduler,
            registration: None,
            publish_test_descendant: &no_descendant,
            current: None,
            authority: super::super::ExecutionLeaseAuthoritySlot::new(Some(lease)),
            exec_replacement: None,
        };
        let exit = executor.run_until_boundary(&AtomicBool::new(false), &mut submission);
        let refusal = match exit {
            Err(TrapError::Hypervisor(refusal)) => refusal,
            Err(other) => panic!("{verdict:?}: refused as another error: {other}"),
            Ok(_) => panic!("{verdict:?}: a loaded seat accepted an idle-only verdict"),
        };
        assert_eq!(refusal, "a loaded stop yielded an idle peer's verdict");
        assert_eq!(
            taken(&log),
            [Event::LoadedEntered],
            "{verdict:?}: the task was entered once and nothing was finished"
        );
        assert_eq!(
            executor.lane.loaded_task(),
            Some(TASK),
            "{verdict:?}: the refusal leaves the task loaded"
        );
        assert!(
            completed
                .try_recv()
                .is_ok_and(|done| done.is_err_and(|error| error.contains(&refusal))),
            "{verdict:?}: the run completes with the refusal"
        );
    }
}

/// A loaded stop served as a settled root exit is refused through the
/// executor's production boundary (`run_until_boundary`), like the other
/// idle-only verdicts (#4073 review P0-1). The exit is built by its only
/// constructor, [`IdleRootExit::settle`], on the zone slot the seat leases;
/// the loaded seat must neither resume nor hand the terminal on. The
/// boundary is fatal, the task stays loaded on the seat, the run completes
/// with the refusal, and the exiting task owes no terminal.
///
/// The settlement's own effects (the slot's installed space retired, the
/// vCPU left on the maintenance root) are the constructor's, and production
/// builds the value only under `StopSeat::Idle` (`soft_a64.rs` and
/// `backend.rs`). The projection protects what follows the verdict: the
/// resume, the terminal hand-off and the idle slot's admission.
#[test]
fn loaded_stop_served_as_a_settled_root_exit_is_refused() {
    test_zone!(zone, slot);
    let mut probe = probe(41_733);
    let status = carrick_sched_core::process::TerminationStatus::signaled(9, false);
    // EL1 installed the exiting space on the slot, then crossed; the host
    // settles the crossing with the production constructor.
    zone.occupancy
        .install(
            carrick_sched_core::ExecutionSlot::zone(slot),
            probe.context.shared().mm().id().address_space(),
        )
        .unwrap();
    let exit = crate::host_globals_tests::with_test_zone(zone, || {
        IdleRootExit::settle(slot, status, exit_binding(&probe.context), || Ok(()))
    })
    .expect("the production settlement");
    load(&mut probe);
    let Probe {
        mut executor,
        lease,
        log,
        context,
        _completed: completed,
        ..
    } = probe;
    executor.lane.seat_mut().loaded = Some(ProbeLoaded::RootExit(exit));
    taken(&log);
    let scheduler = Arc::clone(&executor.lane.scheduler);
    let no_descendant = |_, _| -> Result<(), TrapError> { no_guest() };
    let mut submission = ExecutorSubmissionContext {
        scheduler: &scheduler,
        registration: None,
        publish_test_descendant: &no_descendant,
        current: None,
        authority: super::super::ExecutionLeaseAuthoritySlot::new(Some(lease)),
        exec_replacement: None,
    };
    let exit = executor.run_until_boundary(&AtomicBool::new(false), &mut submission);
    let refusal = match exit {
        Err(TrapError::Hypervisor(refusal)) => refusal,
        Err(other) => panic!("a root exit was refused as another error: {other}"),
        Ok(exit) => panic!("a loaded seat accepted a settled root exit as {exit:?}"),
    };
    assert_eq!(refusal, "a loaded stop yielded an idle peer's verdict");
    assert_eq!(
        taken(&log),
        [Event::LoadedEntered],
        "the task was entered once and nothing was finished"
    );
    assert_eq!(
        executor.lane.loaded_task(),
        Some(TASK),
        "the refusal leaves the task loaded"
    );
    assert!(
        completed
            .try_recv()
            .is_ok_and(|done| done.is_err_and(|error| error.contains(&refusal))),
        "the run completes with the refusal"
    );
    let key = context.thread().key();
    assert_eq!(
        context.task().take_native_root_exit_for(key),
        None,
        "the refused root exit hands no terminal on"
    );
}

/// An idle stop served as a loaded seat's exit is refused through the pool's
/// idle wait: the wait is fatal, the slot is not admitted as idle, and the
/// idle kick is disarmed (#4070).
#[test]
fn idle_stop_served_as_a_loaded_exit_is_refused() {
    test_zone!(zone, slot);
    let (kernel, _root) = bootstrap(23_611);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let registration = scheduler.register_executor(kick.clone()).unwrap();
    let log = Log::default();
    let (mut executor, _completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(slot),
        Some(ProbeIdle::LoadedExit),
    );
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
        match next {
            Err(super::super::NextError::Fatal(refusal)) => assert!(
                refusal.contains("the idle peer's stop yielded a loaded exit"),
                "refusal: {refusal}"
            ),
            Ok(next) => panic!(
                "an idle seat accepted a loaded exit (a task: {})",
                next.is_some()
            ),
            Err(_) => panic!("an idle seat refused a loaded exit as a non-fatal error"),
        }
    });
    assert!(
        executor.lane.idle_armed.is_none(),
        "the refused idle stop disarms the idle kick"
    );
    assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
    assert_eq!(
        taken(&log),
        [Event::BoundCpu(Some(0)), Event::IdleEntered],
        "the idle peer was entered once and nothing was finished"
    );
    executor.destroy().unwrap();
    scheduler.unregister_executor(&registration).unwrap();
}

/// #4123 (P1 of #4114): a root exit that crosses on the idle zone seat is
/// the ring's verdict, and the carrier lane applies it as the run's terminal.
/// No host thread owns it: each crossing below names an exiting member, in
/// turn, that is the host leader itself, a ring-owned birth beside the parked
/// host leader (no host thread), and a member of a process with no host
/// member left. Every one publishes the ring's exact status once, keeps the
/// executor serving, settles the slot, and wakes and owes nothing to a host
/// thread, the parked leader and a vfork child sharing the MM included. On
/// #4118's head a ring-owned member's crossing killed the executor
/// (`OwnerGone`).
#[test]
fn zone_seat_idle_root_exit_publishes_the_ring_verdict_without_a_host_owner() {
    use carrick_kernel::kernel::objects::{BlockedReason, ThreadExecutionState};
    const MEMBER_TID: u64 = 23_610;
    const MEMBER_SERIAL: u64 = 0x77;
    test_zone!(zone, slot);
    let (kernel, root) = bootstrap(23_594);
    root.thread().set_affinity(CpuAffinity::all(1));
    let child = vfork_child(&kernel, &root, 23_597);
    child.thread().set_affinity(CpuAffinity::all(1));
    assert_eq!(child.shared().mm().id(), root.shared().mm().id());
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let idle = scheduler.register_executor(kick.clone()).unwrap();
    // Both processes park on the host.
    let _root_authority = enqueue_root(&scheduler, &root, publish(&root, 0x7203));
    scheduler
        .settle_blocked(scheduler.take(&idle).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let _child_authority = enqueue_root(&scheduler, &child, publish(&child, 0x7204));
    scheduler
        .settle_blocked(scheduler.take(&idle).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let mm = root.shared().mm().id().entry_key();
    let ring_member = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(MEMBER_TID),
        generation: carrick_core_abi::SnapshotGeneration::INITIAL,
        mm,
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(MEMBER_SERIAL),
    };
    // A process with no host member at all: its MM and member name nothing
    // in the host registry (its host leader retired before the last member
    // took the exit).
    let hostless = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(MEMBER_TID + 1),
        generation: carrick_core_abi::SnapshotGeneration::INITIAL,
        mm: carrick_core_abi::EntryMmKey::from_raw(mm.raw() + 0x40),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(MEMBER_SERIAL + 1),
    };
    let crossings = [
        // The leader's own crossing first: a lane that also handed it to the
        // pool would wake the leader and owe it the terminal.
        (
            exit_binding(&root),
            root.shared().mm().id().address_space(),
            carrick_sched_core::process::TerminationStatus::signaled(11, true),
        ),
        (
            ring_member,
            root.shared().mm().id().address_space(),
            carrick_sched_core::process::TerminationStatus::exited(61),
        ),
        (
            hostless,
            carrick_sched_core::AddressSpaceKey::new(
                std::num::NonZeroU64::new(hostless.mm.raw()).unwrap(),
            ),
            carrick_sched_core::process::TerminationStatus::signaled(9, false),
        ),
    ];
    for (binding, space, status) in crossings {
        assert_eq!(
            ThreadKey::from_execution_binding(binding)
                .is_some_and(|key| { key == root.thread().key() || key == child.thread().key() }),
            binding == exit_binding(&root),
            "only the leader's crossing names a host thread"
        );
        // EL1 installed the exiting space on the idle vCPU, then crossed.
        zone.occupancy
            .install(carrick_sched_core::ExecutionSlot::zone(slot), space)
            .unwrap();
        let log = Log::default();
        let (mut executor, completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::RootExit(status, binding)),
        );
        crate::host_globals_tests::with_test_zone(zone, || {
            let next = next_runnable(&scheduler, &mut executor, &idle, &kick);
            assert!(
                matches!(next, Ok(None)),
                "the idle executor survives the crossing and keeps serving: {:?}",
                next.as_ref().err().map(|_| "fatal")
            );
            assert_eq!(
                zone.installed_space(slot),
                0,
                "the crossing's slot no longer names the exiting space"
            );
        });
        assert_eq!(
            completed.try_recv(),
            Ok(Ok(status)),
            "the lane publishes the ring's exact status as the run's terminal"
        );
        assert!(
            completed.try_recv().is_err(),
            "the run's terminal is published once"
        );
        for (context, what) in [
            (&root, "the parked host leader"),
            (&child, "the vfork child"),
        ] {
            assert!(
                matches!(
                    context.thread().execution_state(),
                    ThreadExecutionState::Blocked { .. }
                ),
                "{what} is not woken to own the terminal"
            );
            assert_eq!(
                context
                    .task()
                    .take_native_root_exit_for(context.thread().key()),
                None,
                "{what} is owed no terminal"
            );
        }
        executor.destroy().unwrap();
    }
}

/// #4126 review: once the lane published the run's terminal, it is done. The
/// production pool loop goes round again (`Ok(None)` at the worker loop), and
/// every later idle entry on the same lane is refused (`Unsupported`) before
/// it reaches the seat. The seat below is scripted with a second root-exit
/// verdict (another member's exit racing in after the publication, on a slot
/// EL1 installed the space on again): it is never entered, its space is not
/// retired and no second terminal is published. The refused entry sends the
/// pool to the host run queue's blocking take, as every `Unsupported` idle
/// entry does; the seat asks for a residency flush at the idle entry, so that
/// take returns the worker loop's `FlushRequested` instead of parking here.
#[test]
fn zone_seat_refuses_every_idle_entry_after_publishing_the_runs_terminal() {
    use carrick_kernel::kernel::objects::BlockedReason;
    const MEMBER_TID: u64 = 23_620;
    test_zone!(zone, slot);
    let (kernel, root) = bootstrap(23_598);
    root.thread().set_affinity(CpuAffinity::all(1));
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let idle = scheduler.register_executor(kick.clone()).unwrap();
    let _root_authority = enqueue_root(&scheduler, &root, publish(&root, 0x7205));
    scheduler
        .settle_blocked(scheduler.take(&idle).unwrap(), BlockedReason::HostWait)
        .unwrap();
    let space = root.shared().mm().id().address_space();
    let ring_member = carrick_core_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(MEMBER_TID),
        generation: carrick_core_abi::SnapshotGeneration::INITIAL,
        mm: root.shared().mm().id().entry_key(),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(0x79),
    };
    let published = carrick_sched_core::process::TerminationStatus::exited(61);
    let racing = carrick_sched_core::process::TerminationStatus::signaled(9, false);
    assert_ne!(published, racing, "the two verdicts are distinguishable");
    zone.occupancy
        .install(carrick_sched_core::ExecutionSlot::zone(slot), space)
        .unwrap();
    let log = Log::default();
    let (mut executor, completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(slot),
        Some(ProbeIdle::RootExit(published, ring_member)),
    );
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &idle, &kick);
        assert!(
            matches!(next, Ok(None)),
            "the publishing entry sends the pool round its loop: {:?}",
            next.as_ref().err().map(|_| "fatal")
        );
    });
    assert_eq!(
        completed.try_recv(),
        Ok(Ok(published)),
        "the first verdict is the run's terminal"
    );
    assert_eq!(
        taken(&log),
        [
            Event::BoundCpu(idle.bound_cpu().map(|cpu| cpu.as_u32())),
            Event::IdleEntered
        ],
        "the publishing entry entered the seat once"
    );
    // A second verdict races in after the publication: EL1 installed the
    // space on the slot again and the seat's next stop would carry it.
    zone.occupancy
        .install(carrick_sched_core::ExecutionSlot::zone(slot), space)
        .unwrap();
    executor.lane.seat.idle = Some(ProbeIdle::RootExit(racing, exit_binding(&root)));
    let flushing = Arc::clone(&scheduler);
    let executor_id = idle.id();
    executor.lane.seat.on_bound_cpu = Some(Box::new(move || {
        flushing.request_residency_flush(executor_id);
    }));
    crate::host_globals_tests::with_test_zone(zone, || {
        let next = next_runnable(&scheduler, &mut executor, &idle, &kick);
        assert_eq!(
            completed.try_recv(),
            Err(mpsc::TryRecvError::Empty),
            "a later idle entry publishes no second terminal"
        );
        assert_eq!(
            taken(&log),
            [Event::BoundCpu(idle.bound_cpu().map(|cpu| cpu.as_u32()))],
            "the pool reached the idle entry, and the lane refused it before the seat"
        );
        assert!(
            matches!(
                executor.lane.seat.idle,
                Some(ProbeIdle::RootExit(status, _)) if status == racing
            ),
            "the racing verdict was never taken off the seat"
        );
        assert_eq!(
            zone.installed_space(slot),
            space.raw(),
            "the refused entry retired nothing from the slot"
        );
        assert!(
            matches!(
                next,
                Err(super::super::NextError::Queue(
                    carrick_kernel::kernel::RunQueueError::FlushRequested
                ))
            ),
            "the refused entry sends the pool to the host queue's take: {:?}",
            next.as_ref().map(Option::is_some).err().map(|_| "error")
        );
    });
    assert!(
        executor.lane.idle_armed.is_none(),
        "the refused entry's arm does not outlive it"
    );
    executor.destroy().unwrap();
    assert!(
        completed.try_recv().is_err(),
        "a published lane's teardown reports nothing more"
    );
}

/// With the EL1 zone disabled (`el1_zone::zone() == None`), a zone seat does
/// not have a physical idle lane: it must not enter `GuestIdleTarget::Physical`
/// or `run_idle_peer`, and must park on and take from the host run queue
/// instead. A non-zone physical idle peer seat still reports
/// `has_physical_idle_lane() == true`.
#[test]
fn zone_seat_with_zone_disabled_parks_on_host_queue_instead_of_physical_idle() {
    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    assert!(
        carrick_kernel::el1_zone::zone().is_none(),
        "this witness requires the EL1 zone to be disabled"
    );
    let (kernel, a) = bootstrap(23_598);
    a.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &a, 23_599);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let registration = scheduler.register_executor(kick.clone()).unwrap();
    let origin = scheduler.register_executor(worker_kick()).unwrap();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 0x7205));
    scheduler
        .settle_blocked(
            scheduler.take(&origin).unwrap(),
            carrick_kernel::kernel::objects::BlockedReason::HostWait,
        )
        .unwrap();
    let generation = publish(&a, 0x7206);
    let key = a.thread().key();

    let log = Log::default();
    let (mut executor, _completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(carrick_el1_abi::SlotId::new(0)),
        Some(ProbeIdle::Idle),
    );
    let (mut physical_executor, _physical_completed) =
        executor_on(Arc::clone(&scheduler), &Log::default(), None, None);
    physical_executor.lane.seat.physical_idle = true;
    assert!(
        physical_executor.has_physical_idle_lane(),
        "a physical idle peer without a zone slot keeps its physical idle lane"
    );

    let arrived = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    scheduler.install_pre_park_gate(Arc::clone(&arrived), Arc::clone(&resume));

    let next = std::thread::scope(|scope| {
        let poster_scheduler = Arc::clone(&scheduler);
        let poster_arrived = Arc::clone(&arrived);
        let poster_resume = Arc::clone(&resume);
        let poster = scope.spawn(move || {
            poster_arrived.wait();
            poster_scheduler.make_runnable(key).unwrap();
            poster_resume.wait();
        });
        let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
        poster.join().expect("poster thread finished");
        next
    });

    assert!(
        !taken(&log).contains(&Event::IdleEntered),
        "a zone seat with the zone disabled must not enter run_idle_peer"
    );
    assert_eq!(
        executor.lane.idle_kick.snapshot(),
        (false, 0, 0),
        "a zone seat with the zone disabled must not arm physical idle"
    );
    assert!(
        !executor.has_physical_idle_lane(),
        "a zone seat must not advertise a physical idle lane"
    );
    let running = next
        .unwrap_or_else(|_| panic!("next_runnable failed on host queue"))
        .expect("zone seat with zone disabled must take from the host run queue");
    assert_eq!(running.thread_key(), key);
    assert_eq!(running.generation(), generation);
    scheduler.settle_exited(running).unwrap();
    physical_executor.destroy().unwrap();
    executor.destroy().unwrap();
    scheduler.unregister_executor(&registration).unwrap();
    scheduler.unregister_executor(&origin).unwrap();
    drop(partner_authority);
}

/// Two live threads witness the arm-before-probe lost-wakeup ordering:
/// thread 1 arms its idle entry before the final probe; thread 2 posts work
/// through the scheduler inside the final probe's pre-park window (between
/// arm and idle wait) using deterministic barriers. Because the entry was
/// armed before the probe, the slot kicker latches on the armed CPU and
/// `wait_in_guest` wakes immediately; a late arm after the probe loses the
/// kick and times out.
#[test]
fn zone_seat_wakes_when_work_is_posted_between_arm_and_probe() {
    test_zone!(zone, slot, host_globals);
    let custody = host_globals.share();
    let (kernel, target) = bootstrap(23_600);
    target.thread().set_affinity(CpuAffinity::all(1));
    let partner = sibling(&kernel, &target, 23_601);
    let scheduler = Arc::new(single_cpu_scheduler(kernel));
    let kick = worker_kick();
    let destination = scheduler.register_executor(kick.clone()).unwrap();
    let origin = scheduler.register_executor(worker_kick()).unwrap();
    let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 0x7207));
    scheduler
        .settle_blocked(
            scheduler.take(&origin).unwrap(),
            carrick_kernel::kernel::objects::BlockedReason::HostWait,
        )
        .unwrap();
    let generation = publish(&target, 0x7208);
    let target_key = target.thread().key();

    let log = Log::default();
    let (mut executor, _completed) = executor_on(
        Arc::clone(&scheduler),
        &log,
        Some(slot),
        Some(ProbeIdle::WaitForKick),
    );
    let idle_kick = executor.lane.idle_kick.clone();
    let _slot_kicker =
        carrick_kernel::el1_zone::register_slot_kicker(Box::new(move |kicked, _| {
            if kicked == slot {
                carrick_hal::VcpuKickDyn::kick(&idle_kick);
            }
        }));

    let arrived = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    {
        let gate_scheduler = Arc::clone(&scheduler);
        let gate_arrived = Arc::clone(&arrived);
        let gate_resume = Arc::clone(&resume);
        kick.install_before_guest_idle(move || {
            gate_scheduler.install_pre_park_gate(gate_arrived, gate_resume);
        });
    }

    std::thread::scope(|scope| {
        let poster_scheduler = Arc::clone(&scheduler);
        let poster_arrived = Arc::clone(&arrived);
        let poster_resume = Arc::clone(&resume);
        let poster = scope.spawn(move || {
            crate::host_globals_tests::with_shared_test_zone(custody, zone, || {
                poster_arrived.wait();
                poster_scheduler.make_runnable(target_key).unwrap();
                poster_resume.wait();
            });
        });

        crate::host_globals_tests::with_shared_test_zone(custody, zone, || {
            let first = next_runnable(&scheduler, &mut executor, &destination, &kick);
            assert!(
                matches!(first, Ok(None)),
                "armed idle entry must wake on a kick posted before wait_in_guest: {:?}",
                first.as_ref().err().map(|_| "lost wakeup or error")
            );
            assert!(
                executor.lane.idle_armed.is_none(),
                "the idle arm is dropped after waking"
            );
            assert_eq!(
                executor.lane.idle_kick.snapshot(),
                (false, 1, 1),
                "idle wait armed once and disarmed once"
            );
            let events = taken(&log);
            assert!(
                events.contains(&Event::IdleEntered),
                "the idler entered wait_in_guest and woke from its latched kick"
            );

            let second = next_runnable(&scheduler, &mut executor, &destination, &kick)
                .unwrap_or_else(|_| panic!("second next_runnable after wake"));
            let running = second.expect("the woken idler claims the posted thread");
            assert_eq!(running.thread_key(), target_key);
            assert_eq!(running.generation(), generation);
            scheduler.settle_exited(running).unwrap();
        });

        poster.join().expect("poster thread finished");
    });

    executor.destroy().unwrap();
    scheduler.unregister_executor(&destination).unwrap();
    scheduler.unregister_executor(&origin).unwrap();
    drop(partner_authority);
}

/// Every exit path after `arm_guest_idle` in `next_runnable`'s zone branch
/// leaves the idle kick disarmed and its `ArmCell` reusable:
/// 1. `arm_guest_idle` returns `Err` (no arm left live, `ArmCell` released).
/// 2. `probe_zone_runnable` returns `Err` (disarms before returning error).
/// 3. `kick.is_shutdown_interrupted()` is true (disarms before falling back to
///    `scheduler.take`).
/// 4. `wait_in_guest` returns `Err` (both a direct idle error and an unsettled
///    zone slot refused by `SettledIdleSlot::admit`).
#[test]
fn zone_seat_disarms_idle_kick_on_every_exit_path() {
    // 1. `arm_guest_idle` returns `Err`.
    {
        test_zone!(zone, slot);
        let (kernel, _root) = bootstrap(23_602);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let kick = worker_kick();
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        let log = Log::default();
        let (mut executor, _completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::Idle),
        );
        executor.lane.seat.cpu.fail_arm = true;
        crate::host_globals_tests::with_test_zone(zone, || {
            let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
            assert!(
                matches!(next, Err(super::super::NextError::Fatal(_))),
                "a refused arm must fail next_runnable"
            );
        });
        assert!(executor.lane.idle_armed.is_none());
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 0, 0));
        assert!(taken(&log).is_empty());
        // `ArmCell` was released on the arm error, so a later arm succeeds.
        executor.lane.seat.cpu.fail_arm = false;
        executor
            .arm_guest_idle()
            .expect("ArmCell must be released after arm failure");
        executor.disarm_guest_idle();
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
        executor.destroy().unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }

    // 2. `probe_zone_runnable` returns `Err` (scheduler shut down before second probe).
    {
        test_zone!(zone, slot);
        let (kernel, _root) = bootstrap(23_603);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let kick = worker_kick();
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        let log = Log::default();
        let (mut executor, _completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::Idle),
        );
        let shutdown_scheduler = Arc::clone(&scheduler);
        kick.install_before_guest_idle(move || {
            shutdown_scheduler.close();
        });
        crate::host_globals_tests::with_test_zone(zone, || {
            let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
            assert!(
                matches!(
                    next,
                    Err(super::super::NextError::Queue(
                        carrick_kernel::kernel::RunQueueError::Closed
                    ))
                ),
                "a close during the second probe must return Queue(Closed)"
            );
        });
        assert!(
            executor.lane.idle_armed.is_none(),
            "probe_zone_runnable Err must disarm the idle kick"
        );
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
        assert!(!taken(&log).contains(&Event::IdleEntered));
        executor.destroy().unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }

    // 3. `kick.is_shutdown_interrupted()` returns `true` after second probe.
    {
        test_zone!(zone, slot, host_globals);
        let custody = host_globals.share();
        let (kernel, target) = bootstrap(23_604);
        target.thread().set_affinity(CpuAffinity::all(1));
        let partner = sibling(&kernel, &target, 23_605);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let kick = worker_kick();
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        let origin = scheduler.register_executor(worker_kick()).unwrap();
        let partner_authority = enqueue_root(&scheduler, &partner, publish(&partner, 0x7209));
        scheduler
            .settle_blocked(
                scheduler.take(&origin).unwrap(),
                carrick_kernel::kernel::objects::BlockedReason::HostWait,
            )
            .unwrap();
        let generation = publish(&target, 0x720a);
        let target_key = target.thread().key();

        let log = Log::default();
        let (mut executor, _completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::Idle),
        );
        let arrived = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        {
            let gate_scheduler = Arc::clone(&scheduler);
            let gate_arrived = Arc::clone(&arrived);
            let gate_resume = Arc::clone(&resume);
            kick.install_before_guest_idle(move || {
                gate_scheduler.install_pre_park_gate(gate_arrived, gate_resume);
            });
        }
        std::thread::scope(|scope| {
            let interrupter_scheduler = Arc::clone(&scheduler);
            let interrupter_kick = Arc::clone(&kick);
            let interrupter_arrived = Arc::clone(&arrived);
            let interrupter_resume = Arc::clone(&resume);
            let interrupter = scope.spawn(move || {
                crate::host_globals_tests::with_shared_test_zone(custody, zone, || {
                    interrupter_arrived.wait();
                    interrupter_kick.interrupt_for_shutdown();
                    interrupter_scheduler.make_runnable(target_key).unwrap();
                    interrupter_resume.wait();
                });
            });
            crate::host_globals_tests::with_shared_test_zone(custody, zone, || {
                let next = next_runnable(&scheduler, &mut executor, &registration, &kick)
                    .unwrap_or_else(|_| panic!("shutdown-interrupted take failed"));
                let running = next.expect("shutdown-interrupted fallback takes from host queue");
                assert_eq!(running.thread_key(), target_key);
                assert_eq!(running.generation(), generation);
                scheduler.settle_exited(running).unwrap();
            });
            interrupter.join().expect("interrupter thread finished");
        });
        assert!(
            executor.lane.idle_armed.is_none(),
            "shutdown-interrupted branch must disarm the idle kick"
        );
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
        assert!(!taken(&log).contains(&Event::IdleEntered));
        executor.destroy().unwrap();
        scheduler.unregister_executor(&registration).unwrap();
        scheduler.unregister_executor(&origin).unwrap();
        drop(partner_authority);
    }

    // 4a. `wait_in_guest` returns `Err` (direct idle entry error).
    {
        test_zone!(zone, slot);
        let (kernel, _root) = bootstrap(23_606);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let kick = worker_kick();
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        let log = Log::default();
        let (mut executor, _completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::Error),
        );
        crate::host_globals_tests::with_test_zone(zone, || {
            let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
            assert!(
                matches!(next, Err(super::super::NextError::Fatal(_))),
                "wait_in_guest error must surface as Fatal"
            );
        });
        assert!(
            executor.lane.idle_armed.is_none(),
            "wait_in_guest Err must disarm the idle kick"
        );
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
        assert!(taken(&log).contains(&Event::IdleEntered));
        executor.destroy().unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }

    // 4b. `wait_in_guest` returns `Err` because `SettledIdleSlot::admit`
    // refuses a zone slot that still names an installed address space.
    {
        test_zone!(zone, slot);
        let (kernel, root) = bootstrap(23_607);
        let scheduler = Arc::new(single_cpu_scheduler(kernel));
        let kick = worker_kick();
        let registration = scheduler.register_executor(kick.clone()).unwrap();
        zone.occupancy
            .install(
                carrick_sched_core::ExecutionSlot::zone(slot),
                root.shared().mm().id().address_space(),
            )
            .unwrap();
        let log = Log::default();
        let (mut executor, _completed) = executor_on(
            Arc::clone(&scheduler),
            &log,
            Some(slot),
            Some(ProbeIdle::Idle),
        );
        crate::host_globals_tests::with_test_zone(zone, || {
            let next = next_runnable(&scheduler, &mut executor, &registration, &kick);
            match next {
                Err(super::super::NextError::Fatal(message)) => assert!(
                    message.contains("still names address space"),
                    "unexpected refusal message: {message}"
                ),
                other => panic!(
                    "an unsettled zone slot must be refused: {:?}",
                    other.is_ok()
                ),
            }
        });
        assert!(
            executor.lane.idle_armed.is_none(),
            "unsettled idle refusal must disarm the idle kick"
        );
        assert_eq!(executor.lane.idle_kick.snapshot(), (false, 1, 1));
        executor.destroy().unwrap();
        scheduler.unregister_executor(&registration).unwrap();
    }
}

/// Host-owned thread births on a carrier pool (#3901), through the
/// Kernel's production first-entry adoption
/// (`Kernel::adopt_born_thread_at_first_entry`, which the pool's zone probe
/// calls) and the real [`CarrierThreadBirths`] factory.
mod thread_births {
    use std::sync::{Arc, Mutex};

    use carrick_abi::LinuxGuestAbi;
    use carrick_hal::threaded::GuestCpuState;
    use carrick_hal::{ThreadId, TrapError};
    use carrick_kernel::kernel::FirstEntryAdoption;
    use carrick_kernel::kernel::continuation::test_support::bootstrap;
    use carrick_kernel::kernel::objects::{ExecutionGeneration, ExecutorId, MigratableTaskState};
    use carrick_kernel::kernel::scheduler::CpuAffinity;
    use carrick_kernel::kernel::{KernelContext, Scheduler};
    use zerocopy::FromZeros as _;

    use super::super::super::binding::TaskLoadIdentity;
    use super::super::super::tests::single_cpu_scheduler;
    use super::super::births::CarrierThreadBirths;
    use super::{Log, ProbeBinding, ProbeSeat};
    use crate::vcpu_loop::executor::binding::TaskBindingDirectory;
    use crate::vcpu_loop::executor::tests::{abi_born_sibling_published, test_guest_cpu_state};

    struct Pool {
        kernel: Arc<carrick_kernel::kernel::Kernel>,
        root: KernelContext,
        scheduler: Arc<Scheduler>,
        directory: Arc<TaskBindingDirectory<ProbeBinding>>,
        image: MigratableTaskState,
    }

    /// The process's image, stamped with its MM and ASID generation as a
    /// carrier stamps the image it publishes.
    fn image_of(context: &KernelContext, marker: u64) -> MigratableTaskState {
        let mm = context.shared().mm().id();
        let GuestCpuState::Aarch64V1(cpu) = test_guest_cpu_state(marker) else {
            unreachable!("the test image is AArch64");
        };
        let mut cpu = (*cpu).clone();
        cpu.mm_generation = mm.raw();
        cpu.asid_generation = mm.raw();
        MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(cpu),
            mm,
            asid_generation: mm.raw(),
        }
    }

    fn bind_probe(
        context: &KernelContext,
        state: &MigratableTaskState,
    ) -> Result<ProbeBinding, TrapError> {
        Ok(ProbeBinding {
            identity: TaskLoadIdentity {
                abi: LinuxGuestAbi::Aarch64,
                version: 1,
                mm: state.mm,
                asid_generation: state.asid_generation,
            },
            thread: context.thread().key(),
            log: Log::default(),
            loaded: Mutex::new(None),
        })
    }

    /// A process whose task holds the real factory over a one-CPU pool.
    fn pool(pid: i32) -> Pool {
        let (kernel, root) = bootstrap(pid);
        root.thread().set_affinity(CpuAffinity::all(1));
        let scheduler = Arc::new(single_cpu_scheduler(kernel.clone()));
        let directory = Arc::new(TaskBindingDirectory::<ProbeBinding>::default());
        let image = image_of(&root, 0x7100);
        CarrierThreadBirths::<ProbeSeat, ProbeBinding>::install(
            &root,
            image.clone(),
            &scheduler,
            &directory,
            Box::new(bind_probe),
        )
        .expect("install the pool's thread births");
        Pool {
            kernel,
            root,
            scheduler,
            directory,
            image,
        }
    }

    /// A born frame whose words differ from the process image's and from
    /// each other, with high bits set: a truncated or swapped word shows.
    fn born_frame() -> carrick_el1_abi::ThreadCtx {
        let mut frame = carrick_el1_abi::ThreadCtx::new_zeroed();
        frame.x = std::array::from_fn(|index| 0x8000_0000_0b00_0000 + index as u64);
        frame.pc = 0x9000_0000_0000_1004;
        frame.pstate = 0;
        frame.sp_el0 = 0xa000_0000_0000_2000;
        frame.tpidr_el0 = 0xb000_0000_0000_3000;
        frame
    }

    /// The born thread gets the pool's three things in order: the stopped
    /// birth retires while its binding is still dormant, then the binding
    /// is active and the thread is runnable at its first generation with
    /// the born frame over the process's translation state.
    #[test]
    fn a_born_thread_becomes_a_runnable_row_with_its_own_binding() {
        let pool = pool(19_931);
        let born = abi_born_sibling_published(&pool.kernel, &pool.root);
        let key = born.thread().key();
        let frame = born_frame();
        let mut retired = Vec::new();
        let adoption = pool
            .kernel
            .adopt_born_thread_at_first_entry(key, &frame, &mut || {
                retired.push(
                    pool.directory
                        .resolve_active(key, ExecutionGeneration::INITIAL)
                        .is_ok(),
                );
                Ok(())
            });
        assert_eq!(adoption, Ok(FirstEntryAdoption::Adopted));
        assert_eq!(
            retired,
            [false],
            "the stopped birth retires once, before its binding is active"
        );
        let binding = pool
            .directory
            .resolve_active(key, ExecutionGeneration::INITIAL)
            .expect("the born thread's binding is active");
        assert_eq!(binding.thread, key);
        assert_eq!(binding.identity.mm, pool.image.mm);
        let lease = born
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(43))
                    .expect("transitional executor"),
            )
            .expect("the born thread is runnable at its first generation");
        assert_eq!(lease.generation(), ExecutionGeneration::INITIAL);
        let (GuestCpuState::Aarch64V1(cpu), GuestCpuState::Aarch64V1(process)) = (
            &lease
                .task_state_for_restore(
                    LinuxGuestAbi::Aarch64,
                    1,
                    pool.image.mm,
                    pool.image.asid_generation,
                )
                .expect("the published image")
                .cpu,
            &pool.image.cpu,
        ) else {
            panic!("the born image is AArch64");
        };
        assert_eq!(cpu.gprs, frame.x);
        assert_eq!(
            (cpu.pc, cpu.sp_el0, cpu.tpidr_el0),
            (frame.pc, frame.sp_el0, frame.tpidr_el0)
        );
        assert_eq!(
            (cpu.ttbr0, cpu.ttbr1, cpu.tcr),
            (process.ttbr0, process.ttbr1, process.tcr),
            "the born thread runs in its process's address space"
        );
    }

    /// A reservation is one exact thread's: offered for the root's own
    /// thread it is refused, nothing retires, no binding appears and the
    /// root is not made runnable.
    #[test]
    fn a_birth_reserved_for_another_thread_is_refused_and_changes_nothing() {
        let pool = pool(19_932);
        let born = abi_born_sibling_published(&pool.kernel, &pool.root);
        let key = born.thread().key();
        let reservation = pool
            .kernel
            .take_thread_birth_adoption(pool.root.task().key(), key)
            .expect("the born thread's reserved capacity");
        let factory = CarrierThreadBirthsProbe::of(&pool);
        let mut retired = 0;
        let refused =
            factory.adopt_first_host_entry(&pool.root, reservation, &born_frame(), &mut || {
                retired += 1;
                Ok(())
            });
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.contains("another exact task or thread")),
            "a foreign thread's reservation was not refused: {refused:?}"
        );
        assert_eq!(retired, 0, "a refused adoption retired the stopped birth");
        assert!(pool.directory.bindings.lock().is_empty());
        assert!(born.thread().execution_state().generation().is_none());
    }

    /// The factory installed on the pool's task, reached as the Kernel
    /// reaches it.
    struct CarrierThreadBirthsProbe;

    impl CarrierThreadBirthsProbe {
        fn of(
            pool: &Pool,
        ) -> Arc<dyn carrick_kernel::kernel::thread_adoption::ThreadBirthAdoptionFactory> {
            // A second factory over the same pool: the task's own is not
            // readable outside the Kernel, and the refusal is the factory's.
            let directory = Arc::clone(&pool.directory);
            CarrierThreadBirths::<ProbeSeat, ProbeBinding>::detached(
                &pool.root,
                pool.image.clone(),
                &pool.scheduler,
                &directory,
                Box::new(bind_probe),
            )
            .expect("a factory over the pool")
        }
    }
}

/// #3901 Runtime P0-2 (portable x86+arm64 witness): a non-last thread exit
/// that hits `KernelOperationError::TaskBusy` parks in `Blocked(ChildState)`
/// via the shared `subscribe_thread_exit_retry` without clearing
/// `clear_child_tid` or releasing its joiner, wakes when the holding
/// reservation releases, and retires via `CarrierExecutor::run_loaded`'s
/// `resume_pending_retry` without ever re-entering the guest.
#[test]
fn carrier_executor_parks_busy_thread_exit_on_reservation_epoch_and_retries_without_reentering_guest()
 {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use carrick_kernel::kernel::KernelOperationError;
    use carrick_kernel::kernel::objects::BlockedReason;

    use super::super::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, TaskActivationProof,
    };
    use super::{CarrierRootPoolConfig, assemble_carrier_root_pool};

    struct RetrySeat {
        cpu: ProbeCpu,
        entries: Arc<AtomicUsize>,
    }
    struct RetrySeats {
        entries: Arc<AtomicUsize>,
    }
    impl CarrierSeatFactory for RetrySeats {
        type Seat = RetrySeat;
        fn claim(&self, _: usize) -> Result<RetrySeat, TrapError> {
            Ok(RetrySeat {
                cpu: ProbeCpu::new(),
                entries: Arc::clone(&self.entries),
            })
        }
    }
    impl CarrierSeat for RetrySeat {
        type TaskId = ProbeTask;
        type Cpu = ProbeCpu;
        type Factory = RetrySeats;
        type Stopped = ();
        type IdleStopped = ();
        fn physical_slot(&self) -> Option<CpuId> {
            Some(CpuId::new(0))
        }
        fn leader_save_point(
            &self,
            _: ProbeTask,
        ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
            Ok(carrick_hal::carrier::stop::LeaderSavePoint::Saveable)
        }
        fn prepare_entry(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn arm_loaded_kick(
            &mut self,
            _: ProbeTask,
            kick: &ProbeKick,
        ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
            ArmedKick::arm(&mut self.cpu, kick)
        }
        fn run_loaded(&mut self, _: ProbeTask, _: &ArmedKick<ProbeCpu>) -> Result<(), TrapError> {
            self.entries.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
        fn reset_for_shutdown(&mut self, _: ProbeTask) -> Result<(), TrapError> {
            Ok(())
        }
        fn audit_boundary(&mut self) -> Result<(), TrapError> {
            Ok(())
        }
        fn is_idle_peer_slot(&self) -> bool {
            false
        }
        fn arm_idle_kick(&mut self, kick: &ProbeKick) -> Result<ArmedKick<ProbeCpu>, TrapError> {
            ArmedKick::arm(&mut self.cpu, kick)
        }
        fn run_idle_peer(&mut self, _: &ArmedKick<ProbeCpu>) -> Result<(), TrapError> {
            no_guest()
        }
        fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
            None
        }
    }

    struct RetryBinding {
        identity: TaskLoadIdentity,
        thread: ThreadKey,
        kernel_binding: carrick_kernel::kernel::KernelTaskBinding,
        loaded: Mutex<Option<GuestCpuState>>,
        pending: Mutex<Option<Option<carrick_kernel::kernel::ReservationChangeSubscription>>>,
        tid_word: Arc<AtomicU32>,
    }
    impl PersistentTaskBinding for RetryBinding {
        fn load_identity(&self) -> TaskLoadIdentity {
            self.identity
        }
        fn validate_task_state(&self, _: &MigratableTaskState) -> Result<(), TrapError> {
            Ok(())
        }
    }
    impl super::super::binding::TaskBindingResolver<RetryBinding>
        for super::super::binding::TaskBindingDirectory<RetryBinding>
    {
        fn install_scheduler(
            self: &Arc<Self>,
            scheduler: &Arc<Scheduler>,
        ) -> Result<(), TrapError> {
            super::super::binding::TaskBindingDirectory::install_scheduler(self, scheduler)
        }
        fn resolve(
            &self,
            thread: ThreadKey,
            generation: ExecutionGeneration,
        ) -> Result<Arc<RetryBinding>, TrapError> {
            self.resolve_active(thread, generation)
        }
    }
    impl IsaTaskBinding<RetrySeat> for RetryBinding {
        type Service = RetryService;
        type SavedSide = ();
        fn task(&self) -> ProbeTask {
            TASK
        }
        fn thread(&self) -> ThreadKey {
            self.thread
        }
        fn is_exec_transferred(&self) -> bool {
            false
        }
        fn load_image(
            &self,
            _: &mut RetrySeat,
            _: &ThreadExecutionLease,
            state: &MigratableTaskState,
        ) -> Result<(), TrapError> {
            *self.loaded.lock().unwrap() = Some(state.cpu.clone());
            Ok(())
        }
        fn save_image(
            &self,
            _: &mut RetrySeat,
            _: ProbeTask,
        ) -> Result<(GuestCpuState, ()), TrapError> {
            Ok((self.loaded.lock().unwrap().clone().unwrap(), ()))
        }
        fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct RetrySignals {
        busy_seen: Arc<Mutex<mpsc::Sender<()>>>,
        retired: Arc<Mutex<mpsc::Sender<()>>>,
    }

    struct RetryService {
        signals: RetrySignals,
    }
    impl RetryService {
        fn try_retire(
            &self,
            lane: &mut Lane<RetrySeat, RetryBinding>,
            binding: &Arc<RetryBinding>,
        ) -> Result<ExecutorExit, TrapError> {
            let context = binding
                .kernel_binding
                .capture(binding.thread.tid)
                .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
            let observed = context.kernel().reservation_epoch();
            match context.kernel().exit_thread(&context, None) {
                Ok(_) => {
                    binding.tid_word.store(0, Ordering::Release);
                    let _ = self.signals.retired.lock().unwrap().send(());
                    lane.publish_exit(())?;
                    Ok(ExecutorExit::Exited)
                }
                Err(KernelOperationError::TaskBusy(_)) => {
                    let sub = crate::vcpu_loop::threads::subscribe_thread_exit_retry(
                        &context,
                        Arc::clone(lane.scheduler()),
                        observed,
                    );
                    *binding.pending.lock().unwrap() = Some(sub);
                    let _ = self.signals.busy_seen.lock().unwrap().send(());
                    Ok(ExecutorExit::Blocked(BlockedReason::ChildState))
                }
                Err(error) => Err(TrapError::Hypervisor(format!("{error:?}"))),
            }
        }
    }

    impl crate::vcpu_loop::executor::service::IsaLeaf<RetrySeat, RetryBinding> for RetryService {
        crate::vcpu_loop::executor::service::probe_leaf!(RetrySeat, RetryBinding);
        fn operation(
            &mut self,
            lane: &mut Lane<RetrySeat, RetryBinding>,
            loaded: Option<
                crate::vcpu_loop::executor::carrier::LoadedSeat<
                    '_,
                    '_,
                    RetrySeat,
                    RetryBinding,
                    Self::Ingress,
                >,
            >,
            op: Self::Operation,
        ) -> Result<ServicedStop, TrapError> {
            use crate::vcpu_loop::executor::service::Stopped;
            let seat = match (loaded, op) {
                (Some(l), Stopped::Loaded(stop)) => StopSeat::Loaded(l, stop),
                (None, Stopped::Idle(stop)) => StopSeat::Idle(stop),
                _ => panic!("probe changed seat"),
            };

            match seat {
                StopSeat::Loaded(LoadedSeat { binding, .. }, ()) => {
                    self.try_retire(lane, binding).map(ServicedStop::Settled)
                }
                StopSeat::Idle(()) => Ok(ServicedStop::Unsupported),
            }
        }
    }
    impl ParkedContextCodec<RetrySeat, RetryBinding> for RetryService {
        type Shared = RetrySignals;
        type RunExit = ();
        type Ingress = ();
        fn create(shared: &Self::Shared) -> Self {
            Self {
                signals: shared.clone(),
            }
        }
        fn publish_ingress(
            &mut self,
            _: &mut Lane<RetrySeat, RetryBinding>,
            _: &Arc<RetryBinding>,
            _: ProbeTask,
            _: ExecutionGeneration,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn resume_pending_retry(
            &mut self,
            lane: &mut Lane<RetrySeat, RetryBinding>,
            binding: &Arc<RetryBinding>,
            _: ProbeTask,
            _: &mut ExecutorSubmissionContext<'_>,
        ) -> Result<Option<ExecutorExit>, TrapError> {
            if binding.pending.lock().unwrap().take().is_none() {
                return Ok(None);
            }
            self.try_retire(lane, binding).map(Some)
        }
        fn resume_blocked(
            &mut self,
            _: &mut Lane<RetrySeat, RetryBinding>,
            _: &Arc<RetryBinding>,
            _: ProbeTask,
            _: &mut ExecutorSubmissionContext<'_>,
        ) -> Result<ExecutorExit, TrapError> {
            no_guest()
        }
        fn signal_pending_at_entry(&self, _: &Lane<RetrySeat, RetryBinding>, (): &()) -> bool {
            false
        }
        fn retarget_loaded_exec(
            &mut self,
            _: &mut RetrySeat,
            _: &Arc<RetryBinding>,
            _: &Arc<RetryBinding>,
            _successor_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
        ) -> Result<(), TrapError> {
            no_guest()
        }
        fn root_exit_terminal(
            &self,
            _: carrick_sched_core::process::TerminationStatus,
            _: usize,
        ) -> Result<(), TrapError> {
            no_guest()
        }
    }

    let (kernel, root) = bootstrap(39021);
    let mm = root.shared().mm().id();
    let GuestCpuState::Aarch64V1(cpu) =
        crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x4000)
    else {
        unreachable!("the test image is AArch64");
    };
    let mut cpu = (*cpu).clone();
    cpu.mm_generation = mm.raw();
    cpu.asid_generation = mm.raw();
    let state = MigratableTaskState {
        cpu: GuestCpuState::from_aarch64_v1(cpu),
        mm,
        asid_generation: mm.raw(),
    };
    let entries = Arc::new(AtomicUsize::new(0));
    let tid_word = Arc::new(AtomicU32::new(0xdead_beef));
    let (busy_tx, busy_rx) = mpsc::channel();
    let (retired_tx, retired_rx) = mpsc::channel();
    let pool = assemble_carrier_root_pool::<RetrySeat, RetryBinding>(
        &root,
        CarrierRootPoolConfig {
            seats: Arc::new(RetrySeats {
                entries: Arc::clone(&entries),
            }),
            cpu_count: 1,
            state: state.clone(),
            max_loaded_exits: 16,
            max_idle_exits: 16,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        {
            let root_key = root.thread().key();
            let kernel_binding = root.task_binding();
            let tid_word = Arc::clone(&tid_word);
            move |state, _| {
                Ok(RetryBinding {
                    identity: TaskLoadIdentity {
                        abi: LinuxGuestAbi::Aarch64,
                        version: 1,
                        mm: state.mm,
                        asid_generation: state.asid_generation,
                    },
                    thread: root_key,
                    kernel_binding,
                    loaded: Mutex::new(None),
                    pending: Mutex::new(None),
                    tid_word,
                })
            }
        },
        move |_| {
            Ok(RetrySignals {
                busy_seen: Arc::new(Mutex::new(busy_tx)),
                retired: Arc::new(Mutex::new(retired_tx)),
            })
        },
    )
    .expect("assemble pool");

    // Keep a live sibling so `root`'s raw `exit` is a non-last thread exit,
    // and hold an exclusive task reservation so `exit_thread` returns `TaskBusy`.
    let sibling_ctx = sibling(&kernel, &root, 39022);
    let reservation = kernel
        .prepare_exec(&sibling_ctx, None)
        .expect("hold exclusive exec reservation");

    let executors = ExecutorPool::start(
        ExecutorPoolConfig {
            bound_workers: 1,
            spare_executors: 0,
            vcpu_ceiling: 1,
            reserve: 0,
        },
        Arc::clone(&pool.scheduler),
        Arc::clone(&pool.factory),
        Arc::clone(&pool.directory),
        ExecutorBoundaryAudit,
    )
    .expect("start pool");

    let start_gate = root
        .thread()
        .take_opened_start_gate(pool.generation)
        .expect("start gate");
    let proof = TaskActivationProof::validate(
        &root,
        &state,
        pool.generation,
        pool.binding.load_identity(),
        start_gate,
    )
    .expect("activation proof");
    pool.dormant
        .activate(&pool.scheduler, Arc::clone(root.thread()), proof)
        .expect("activate exiting thread");

    busy_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker must hit TaskBusy and park");
    assert_eq!(entries.load(Ordering::Acquire), 1);
    assert_eq!(
        tid_word.load(Ordering::Acquire),
        0xdead_beef,
        "clear_child_tid must stay untouched while TaskBusy"
    );
    assert!(
        retired_rx.try_recv().is_err(),
        "worker must not retire while reservation is held"
    );

    // Releasing the reservation advances `reservation_epoch` and wakes worker.
    let epoch_before_drop = kernel.reservation_epoch();
    drop(reservation);
    let epoch_after_drop = kernel.reservation_epoch();

    retired_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_else(|e| {
        panic!(
            "reservation release must wake and retire worker ({e:?}): epoch {epoch_before_drop}->{epoch_after_drop}, state={:?}, completed={:?}, summary={:?}, entries={}",
            root.thread().execution_state(),
            pool.completed.try_recv(),
            pool.scheduler.scheduler_summary(),
            entries.load(Ordering::Acquire),
        )
    });
    let completion = pool
        .completed
        .recv_timeout(Duration::from_secs(5))
        .expect("pool completion");
    assert_eq!(completion, Ok(()));
    executors.shutdown().expect("shutdown pool");
    assert_eq!(
        entries.load(Ordering::Acquire),
        1,
        "retry must retire through resume_pending_retry without re-entering guest"
    );
    assert_eq!(
        tid_word.load(Ordering::Acquire),
        0,
        "clear_child_tid is cleared only once retirement commits"
    );
    assert!(
        root.task_binding()
            .capture(root.thread().key().tid)
            .is_err(),
        "exiting thread retired from kernel graph"
    );
}

/// #4118 / #4142 Bug 1 (portable x86+arm64 production-pool witness):
/// A `Runnable` host leader with no blocked continuation whose process entered
/// `Closing` (`terminal_requested == true`) retires through
/// `CarrierExecutor::run_loaded_lane`'s `retire_terminal_before_entry` (strictly
/// after `arm_loaded_kick` and before `run_loaded`), with zero extra guest
/// entries; while `Open` (`terminal_requested == false`), the same leader
/// enters the guest normally (negative control).
///
/// And a `Running`, never-yielding, compute-spinning host leader blocked inside
/// `run_loaded` is kicked immediately (no timer) by `wake_native_terminal_members`
/// -> `Scheduler::wake_control` -> `deliver_exact` -> `armed.kick()`, exits
/// `run_loaded` once, and retires on the next entry via
/// `retire_terminal_before_entry` without ever re-entering the spin loop.
#[test]
fn carrier_executor_kicks_running_and_retires_runnable_host_leader_on_closing() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::super::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, TaskActivationProof,
    };
    use super::{CarrierRootPoolConfig, assemble_carrier_root_pool};

    #[derive(Clone, Copy)]
    enum SpinMode {
        /// First entry returns a kick while Open (negative control), then the
        /// test sets `Closing` while the leader is Runnable (no continuation)
        /// and expects retirement before a second guest entry.
        RunnablePreempted,
        /// First entry spins inside `run_loaded` waiting on `armed.kick()`
        /// (no timer, no syscalls) until `wake_native_terminal_members` kicks
        /// it; then it must retire without re-entering `run_loaded`.
        RunningSpinner,
    }

    for mode in [SpinMode::RunnablePreempted, SpinMode::RunningSpinner] {
        struct ClosingSeat {
            cpu: ProbeCpu,
            mode: SpinMode,
            entries: Arc<AtomicUsize>,
            in_guest: Arc<Mutex<Option<mpsc::Sender<()>>>>,
            allow_resume: Arc<(Mutex<bool>, Condvar)>,
        }
        struct ClosingSeats {
            mode: SpinMode,
            entries: Arc<AtomicUsize>,
            in_guest: Arc<Mutex<Option<mpsc::Sender<()>>>>,
            allow_resume: Arc<(Mutex<bool>, Condvar)>,
        }
        impl CarrierSeatFactory for ClosingSeats {
            type Seat = ClosingSeat;
            fn claim(&self, _: usize) -> Result<ClosingSeat, TrapError> {
                Ok(ClosingSeat {
                    cpu: ProbeCpu::new(),
                    mode: self.mode,
                    entries: Arc::clone(&self.entries),
                    in_guest: Arc::clone(&self.in_guest),
                    allow_resume: Arc::clone(&self.allow_resume),
                })
            }
        }
        impl CarrierSeat for ClosingSeat {
            type TaskId = ProbeTask;
            type Cpu = ProbeCpu;
            type Factory = ClosingSeats;
            type Stopped = ();
            type IdleStopped = ();
            fn physical_slot(&self) -> Option<CpuId> {
                Some(CpuId::new(0))
            }
            fn leader_save_point(
                &self,
                _: ProbeTask,
            ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
                Ok(carrick_hal::carrier::stop::LeaderSavePoint::Saveable)
            }
            fn prepare_entry(&mut self) -> Result<(), TrapError> {
                Ok(())
            }
            fn arm_loaded_kick(
                &mut self,
                _: ProbeTask,
                kick: &ProbeKick,
            ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
                ArmedKick::arm(&mut self.cpu, kick)
            }
            fn run_loaded(
                &mut self,
                _: ProbeTask,
                armed: &ArmedKick<ProbeCpu>,
            ) -> Result<(), TrapError> {
                let n = self.entries.fetch_add(1, Ordering::AcqRel) + 1;
                if let Some(tx) = self.in_guest.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                match self.mode {
                    SpinMode::RunnablePreempted => {
                        if n == 1 {
                            // First entry ran while Open; yield back so test
                            // marks Closing while Runnable.
                            let (lock, cv) = &*self.allow_resume;
                            let mut ready = lock.lock().unwrap();
                            while !*ready {
                                ready = cv.wait(ready).unwrap();
                            }
                        } else {
                            // A second entry means `retire_terminal_before_entry`
                            // failed to retire the Runnable Closing leader!
                            return Err(TrapError::Hypervisor(
                                "Closing Runnable leader re-entered guest".into(),
                            ));
                        }
                    }
                    SpinMode::RunningSpinner => {
                        if n == 1 {
                            // Compute-spinning host leader: blocks strictly on
                            // the armed kick latch (no timer, no syscall).
                            let (lock, cv) = &*armed.kick().0;
                            let mut state = lock.lock().unwrap();
                            while !state.kicked {
                                state = cv.wait(state).unwrap();
                            }
                        } else {
                            return Err(TrapError::Hypervisor(
                                "Closing kicked leader re-entered spin loop".into(),
                            ));
                        }
                    }
                }
                Ok(())
            }
            fn reset_for_shutdown(&mut self, _: ProbeTask) -> Result<(), TrapError> {
                Ok(())
            }
            fn audit_boundary(&mut self) -> Result<(), TrapError> {
                Ok(())
            }
            fn is_idle_peer_slot(&self) -> bool {
                false
            }
            fn arm_idle_kick(
                &mut self,
                kick: &ProbeKick,
            ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
                ArmedKick::arm(&mut self.cpu, kick)
            }
            fn run_idle_peer(&mut self, _: &ArmedKick<ProbeCpu>) -> Result<(), TrapError> {
                no_guest()
            }
            fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
                None
            }
        }

        struct ClosingBinding {
            identity: TaskLoadIdentity,
            thread: ThreadKey,
            kernel_binding: carrick_kernel::kernel::KernelTaskBinding,
            loaded: Mutex<Option<GuestCpuState>>,
        }
        impl PersistentTaskBinding for ClosingBinding {
            fn load_identity(&self) -> TaskLoadIdentity {
                self.identity
            }
            fn validate_task_state(&self, _: &MigratableTaskState) -> Result<(), TrapError> {
                Ok(())
            }
        }
        impl super::super::binding::TaskBindingResolver<ClosingBinding>
            for super::super::binding::TaskBindingDirectory<ClosingBinding>
        {
            fn install_scheduler(
                self: &Arc<Self>,
                scheduler: &Arc<Scheduler>,
            ) -> Result<(), TrapError> {
                super::super::binding::TaskBindingDirectory::install_scheduler(self, scheduler)
            }
            fn resolve(
                &self,
                thread: ThreadKey,
                generation: ExecutionGeneration,
            ) -> Result<Arc<ClosingBinding>, TrapError> {
                self.resolve_active(thread, generation)
            }
        }
        impl IsaTaskBinding<ClosingSeat> for ClosingBinding {
            type Service = ClosingService;
            type SavedSide = ();
            fn task(&self) -> ProbeTask {
                TASK
            }
            fn thread(&self) -> ThreadKey {
                self.thread
            }
            fn is_exec_transferred(&self) -> bool {
                false
            }
            fn load_image(
                &self,
                _: &mut ClosingSeat,
                _: &ThreadExecutionLease,
                state: &MigratableTaskState,
            ) -> Result<(), TrapError> {
                *self.loaded.lock().unwrap() = Some(state.cpu.clone());
                Ok(())
            }
            fn save_image(
                &self,
                _: &mut ClosingSeat,
                _: ProbeTask,
            ) -> Result<(GuestCpuState, ()), TrapError> {
                Ok((self.loaded.lock().unwrap().clone().unwrap(), ()))
            }
            fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
                Ok(())
            }
        }

        struct ClosingService {
            retired: Arc<Mutex<Option<mpsc::Sender<()>>>>,
            preempt_once: bool,
        }

        impl crate::vcpu_loop::executor::service::IsaLeaf<ClosingSeat, ClosingBinding> for ClosingService {
            crate::vcpu_loop::executor::service::probe_leaf!(ClosingSeat, ClosingBinding);
            fn operation(
                &mut self,
                _: &mut Lane<ClosingSeat, ClosingBinding>,
                loaded: Option<
                    crate::vcpu_loop::executor::carrier::LoadedSeat<
                        '_,
                        '_,
                        ClosingSeat,
                        ClosingBinding,
                        Self::Ingress,
                    >,
                >,
                op: Self::Operation,
            ) -> Result<ServicedStop, TrapError> {
                use crate::vcpu_loop::executor::service::Stopped;
                let seat = match (loaded, op) {
                    (Some(l), Stopped::Loaded(stop)) => StopSeat::Loaded(l, stop),
                    (None, Stopped::Idle(stop)) => StopSeat::Idle(stop),
                    _ => panic!("probe changed seat"),
                };

                let StopSeat::Loaded(_, ()) = seat else {
                    return Ok(ServicedStop::Unsupported);
                };
                if self.preempt_once {
                    self.preempt_once = false;
                    Ok(ServicedStop::Settled(ExecutorExit::Preempted))
                } else {
                    Ok(ServicedStop::Returned)
                }
            }
        }
        impl ParkedContextCodec<ClosingSeat, ClosingBinding> for ClosingService {
            type Shared = (Arc<Mutex<Option<mpsc::Sender<()>>>>, bool);
            type RunExit = ();
            type Ingress = KernelContext;
            fn create(shared: &Self::Shared) -> Self {
                Self {
                    retired: Arc::clone(&shared.0),
                    preempt_once: shared.1,
                }
            }
            fn publish_ingress(
                &mut self,
                _: &mut Lane<ClosingSeat, ClosingBinding>,
                binding: &Arc<ClosingBinding>,
                _: ProbeTask,
                _: ExecutionGeneration,
            ) -> Result<KernelContext, TrapError> {
                binding
                    .kernel_binding
                    .capture(binding.thread.tid)
                    .map_err(|e| TrapError::Hypervisor(e.to_string()))
            }
            fn resume_blocked(
                &mut self,
                _: &mut Lane<ClosingSeat, ClosingBinding>,
                _: &Arc<ClosingBinding>,
                _: ProbeTask,
                _: &mut ExecutorSubmissionContext<'_>,
            ) -> Result<ExecutorExit, TrapError> {
                no_guest()
            }
            fn signal_pending_at_entry(
                &self,
                _: &Lane<ClosingSeat, ClosingBinding>,
                _: &KernelContext,
            ) -> bool {
                false
            }
            fn retire_terminal_before_entry(
                &mut self,
                lane: &mut Lane<ClosingSeat, ClosingBinding>,
                _binding: &Arc<ClosingBinding>,
                _: ProbeTask,
                ingress: &KernelContext,
            ) -> Result<Option<ExecutorExit>, TrapError> {
                if !ingress
                    .thread()
                    .control_slot()
                    .terminal_requested(&ingress.lifecycle_page())
                {
                    return Ok(None);
                }
                ingress
                    .kernel()
                    .exit_thread(ingress, None)
                    .map_err(|e| TrapError::Hypervisor(format!("{e:?}")))?;
                if let Some(tx) = self.retired.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                lane.publish_exit(())?;
                Ok(Some(ExecutorExit::Exited))
            }
            fn retarget_loaded_exec(
                &mut self,
                _: &mut ClosingSeat,
                _: &Arc<ClosingBinding>,
                _: &Arc<ClosingBinding>,
                _successor_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
            ) -> Result<(), TrapError> {
                no_guest()
            }
            fn root_exit_terminal(
                &self,
                _: carrick_sched_core::process::TerminationStatus,
                _: usize,
            ) -> Result<(), TrapError> {
                no_guest()
            }
        }

        let seed = match mode {
            SpinMode::RunnablePreempted => 41181,
            SpinMode::RunningSpinner => 41182,
        };
        let (kernel, root) = bootstrap(seed);
        let _sibling = sibling(&kernel, &root, seed + 1);
        let mm = root.shared().mm().id();
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x4000)
        else {
            unreachable!("the test image is AArch64");
        };
        let mut cpu = (*cpu).clone();
        cpu.mm_generation = mm.raw();
        cpu.asid_generation = mm.raw();
        let state = MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(cpu),
            mm,
            asid_generation: mm.raw(),
        };
        let entries = Arc::new(AtomicUsize::new(0));
        let (in_guest_tx, in_guest_rx) = mpsc::channel();
        let (retired_tx, retired_rx) = mpsc::channel();
        let allow_resume = Arc::new((Mutex::new(false), Condvar::new()));
        let pool = assemble_carrier_root_pool::<ClosingSeat, ClosingBinding>(
            &root,
            CarrierRootPoolConfig {
                seats: Arc::new(ClosingSeats {
                    mode,
                    entries: Arc::clone(&entries),
                    in_guest: Arc::new(Mutex::new(Some(in_guest_tx))),
                    allow_resume: Arc::clone(&allow_resume),
                }),
                cpu_count: 1,
                state: state.clone(),
                max_loaded_exits: 16,
                max_idle_exits: 16,
                #[cfg(feature = "carrier-pool-test-control")]
                loaded_pre_entry_hook: None,
                #[cfg(feature = "carrier-pool-test-control")]
                injected_death: None,
            },
            {
                let root_key = root.thread().key();
                let kernel_binding = root.task_binding();
                move |state, _| {
                    Ok(ClosingBinding {
                        identity: TaskLoadIdentity {
                            abi: LinuxGuestAbi::Aarch64,
                            version: 1,
                            mm: state.mm,
                            asid_generation: state.asid_generation,
                        },
                        thread: root_key,
                        kernel_binding,
                        loaded: Mutex::new(None),
                    })
                }
            },
            move |_| {
                Ok((
                    Arc::new(Mutex::new(Some(retired_tx))),
                    matches!(mode, SpinMode::RunnablePreempted),
                ))
            },
        )
        .expect("assemble pool");

        let executors = ExecutorPool::start(
            ExecutorPoolConfig {
                bound_workers: 1,
                spare_executors: 0,
                vcpu_ceiling: 1,
                reserve: 0,
            },
            Arc::clone(&pool.scheduler),
            Arc::clone(&pool.factory),
            Arc::clone(&pool.directory),
            ExecutorBoundaryAudit,
        )
        .expect("start pool");

        let start_gate = root
            .thread()
            .take_opened_start_gate(pool.generation)
            .expect("start gate");
        let proof = TaskActivationProof::validate(
            &root,
            &state,
            pool.generation,
            pool.binding.load_identity(),
            start_gate,
        )
        .expect("activation proof");
        pool.dormant
            .activate(&pool.scheduler, Arc::clone(root.thread()), proof)
            .expect("activate host leader");

        in_guest_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Open host leader must enter guest (negative control)");
        assert_eq!(entries.load(Ordering::Acquire), 1);

        // Enter Closing on the process's lifecycle page: request host exit on
        // the leader and publish `exit_wait`, then dispatch the shared terminal
        // wake batch (`wake_native_terminal_members`).
        root.thread().control_slot().request_host_exit();
        root.lifecycle_page()
            .publish_exit_wait(carrick_core_abi::EntryMmKey::from_raw(mm.raw()), 0x9000);
        match mode {
            SpinMode::RunnablePreempted => {
                // Let entry 1 preempt back to Runnable; next entry must retire
                // before touching run_loaded.
                let (lock, cv) = &*allow_resume;
                *lock.lock().unwrap() = true;
                cv.notify_all();
                let woken =
                    crate::vcpu_loop::threads::wake_native_terminal_members(&root, &pool.scheduler)
                        .expect("wake closing leader");
                assert_eq!(woken, 1, "Closing wake batch must target the host leader");
            }
            SpinMode::RunningSpinner => {
                let woken =
                    crate::vcpu_loop::threads::wake_native_terminal_members(&root, &pool.scheduler)
                        .expect("kick running spinning host leader");
                assert_eq!(woken, 1, "Closing wake must kick the running host leader");
            }
        }

        retired_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Closing host leader must retire promptly without a timer");
        let completion = pool
            .completed
            .recv_timeout(Duration::from_secs(5))
            .expect("pool completion");
        assert_eq!(completion, Ok(()));
        executors.shutdown().expect("shutdown pool");
        assert_eq!(
            entries.load(Ordering::Acquire),
            1,
            "Closing leader must retire before any second guest entry"
        );
        assert!(
            root.task_binding()
                .capture(root.thread().key().tid)
                .is_err(),
            "Closing host leader retired from kernel graph"
        );
    }
}

/// #4118 Bug (b) (portable x86+arm64 production-pool witness):
/// A host-blocked thread carrying a non-zone `BlockedContinuation::FutexWait`
/// (whose wait-service registration is `Enrolled`, not `Ready`) may be woken
/// via `Scheduler::wake_control`:
/// 1. Under `Closing` (`terminal_requested == true`, as `exit_group` from a
///    ring sibling does via `wake_native_terminal_members`): the lane MUST
///    retire through `retire_terminal_blocked` / `cancel_terminal_blocked_lease`
///    without calling `resume_blocked_lease` (`ready_event()`), never failing
///    with `MissingContinuation`.
/// 2. While `Open` (`terminal_requested == false`, non-terminal control wake):
///    the lane MUST finish the control quantum via
///    `finish_unready_blocked_control_quantum`, preserve the `Enrolled`
///    continuation in `Blocked(HostWait)`, and resume cleanly once the real
///    `futex.wake(...)` producer publishes `Ready`.
#[test]
fn carrier_executor_handles_wake_control_on_host_blocked_continuation() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use carrick_kernel::compat::SyscallArgs;
    use carrick_kernel::dispatch::{DispatchOutcome, SyscallRequest};
    use carrick_kernel::kernel::objects::ThreadExecutionState;
    use carrick_thread::thread::FutexTable;

    use super::super::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, TaskActivationProof,
    };
    use super::{CarrierRootPoolConfig, assemble_carrier_root_pool};

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ControlMode {
        ClosingHostFutex,
        OpenControlThenRealWake,
        MissingControlQuantumFailsClosed,
    }

    for mode in [
        ControlMode::ClosingHostFutex,
        ControlMode::OpenControlThenRealWake,
        ControlMode::MissingControlQuantumFailsClosed,
    ] {
        struct BlockedSeat {
            cpu: ProbeCpu,
            entries: Arc<AtomicUsize>,
        }
        struct BlockedSeats {
            entries: Arc<AtomicUsize>,
        }
        impl CarrierSeatFactory for BlockedSeats {
            type Seat = BlockedSeat;
            fn claim(&self, _: usize) -> Result<BlockedSeat, TrapError> {
                Ok(BlockedSeat {
                    cpu: ProbeCpu::new(),
                    entries: Arc::clone(&self.entries),
                })
            }
        }
        impl CarrierSeat for BlockedSeat {
            type TaskId = ProbeTask;
            type Cpu = ProbeCpu;
            type Factory = BlockedSeats;
            type Stopped = ();
            type IdleStopped = ();
            fn physical_slot(&self) -> Option<CpuId> {
                Some(CpuId::new(0))
            }
            fn leader_save_point(
                &self,
                _: ProbeTask,
            ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
                Ok(carrick_hal::carrier::stop::LeaderSavePoint::Saveable)
            }
            fn prepare_entry(&mut self) -> Result<(), TrapError> {
                Ok(())
            }
            fn arm_loaded_kick(
                &mut self,
                _: ProbeTask,
                kick: &ProbeKick,
            ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
                ArmedKick::arm(&mut self.cpu, kick)
            }
            fn run_loaded(
                &mut self,
                _: ProbeTask,
                _: &ArmedKick<ProbeCpu>,
            ) -> Result<(), TrapError> {
                self.entries.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            fn reset_for_shutdown(&mut self, _: ProbeTask) -> Result<(), TrapError> {
                Ok(())
            }
            fn audit_boundary(&mut self) -> Result<(), TrapError> {
                Ok(())
            }
            fn is_idle_peer_slot(&self) -> bool {
                false
            }
            fn arm_idle_kick(
                &mut self,
                kick: &ProbeKick,
            ) -> Result<ArmedKick<ProbeCpu>, TrapError> {
                ArmedKick::arm(&mut self.cpu, kick)
            }
            fn run_idle_peer(&mut self, _: &ArmedKick<ProbeCpu>) -> Result<(), TrapError> {
                no_guest()
            }
            fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
                None
            }
        }

        struct BlockedBinding {
            identity: TaskLoadIdentity,
            thread: ThreadKey,
            kernel_binding: carrick_kernel::kernel::KernelTaskBinding,
            loaded: Mutex<Option<GuestCpuState>>,
        }
        impl PersistentTaskBinding for BlockedBinding {
            fn load_identity(&self) -> TaskLoadIdentity {
                self.identity
            }
            fn validate_task_state(&self, _: &MigratableTaskState) -> Result<(), TrapError> {
                Ok(())
            }
        }
        impl super::super::binding::TaskBindingResolver<BlockedBinding>
            for super::super::binding::TaskBindingDirectory<BlockedBinding>
        {
            fn install_scheduler(
                self: &Arc<Self>,
                scheduler: &Arc<Scheduler>,
            ) -> Result<(), TrapError> {
                super::super::binding::TaskBindingDirectory::install_scheduler(self, scheduler)
            }
            fn resolve(
                &self,
                thread: ThreadKey,
                generation: ExecutionGeneration,
            ) -> Result<Arc<BlockedBinding>, TrapError> {
                self.resolve_active(thread, generation)
            }
        }
        impl IsaTaskBinding<BlockedSeat> for BlockedBinding {
            type Service = BlockedService;
            type SavedSide = ();
            fn task(&self) -> ProbeTask {
                TASK
            }
            fn thread(&self) -> ThreadKey {
                self.thread
            }
            fn is_exec_transferred(&self) -> bool {
                false
            }
            fn load_image(
                &self,
                _: &mut BlockedSeat,
                _: &ThreadExecutionLease,
                state: &MigratableTaskState,
            ) -> Result<(), TrapError> {
                *self.loaded.lock().unwrap() = Some(state.cpu.clone());
                Ok(())
            }
            fn save_image(
                &self,
                _: &mut BlockedSeat,
                _: ProbeTask,
            ) -> Result<(GuestCpuState, ()), TrapError> {
                Ok((self.loaded.lock().unwrap().clone().unwrap(), ()))
            }
            fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
                Ok(())
            }
        }

        struct BlockedService {
            futex: Arc<FutexTable>,
            parked: Arc<Mutex<Option<mpsc::Sender<()>>>>,
            resumed_futex: Arc<AtomicUsize>,
            drop_control_quantum: bool,
        }

        impl crate::vcpu_loop::executor::service::IsaLeaf<BlockedSeat, BlockedBinding> for BlockedService {
            crate::vcpu_loop::executor::service::probe_leaf!(BlockedSeat, BlockedBinding);
            fn operation(
                &mut self,
                _: &mut Lane<BlockedSeat, BlockedBinding>,
                loaded: Option<
                    crate::vcpu_loop::executor::carrier::LoadedSeat<
                        '_,
                        '_,
                        BlockedSeat,
                        BlockedBinding,
                        Self::Ingress,
                    >,
                >,
                op: Self::Operation,
            ) -> Result<ServicedStop, TrapError> {
                use crate::vcpu_loop::executor::service::Stopped;
                let seat = match (loaded, op) {
                    (Some(l), Stopped::Loaded(stop)) => StopSeat::Loaded(l, stop),
                    (None, Stopped::Idle(stop)) => StopSeat::Idle(stop),
                    _ => panic!("probe changed seat"),
                };

                let StopSeat::Loaded(
                    LoadedSeat {
                        ingress,
                        submission,
                        ..
                    },
                    (),
                ) = seat
                else {
                    return Ok(ServicedStop::Unsupported);
                };
                let wait = self.futex.prepare_wait(0x7000_1000);
                let exit = super::block_on_continuation(
                    &ingress,
                    submission,
                    SyscallRequest::new(98, SyscallArgs::new([0x7000_1000, 0, 0, 0, 0, 0])),
                    match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
                        DispatchOutcome::FutexWait {
                            wait,
                            timeout: None,
                        },
                    ) {
                        carrick_kernel::kernel::continuation::BlockingDispatchSplit::Blocking(
                            blocking,
                        ) => blocking,
                        other => panic!("expected blocking futex wait: {other:?}"),
                    },
                    &self.futex,
                )?;
                if let Some(tx) = self.parked.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                Ok(ServicedStop::Settled(exit))
            }
        }
        impl ParkedContextCodec<BlockedSeat, BlockedBinding> for BlockedService {
            type Shared = (
                Arc<FutexTable>,
                Arc<Mutex<Option<mpsc::Sender<()>>>>,
                Arc<AtomicUsize>,
                bool,
            );
            type RunExit = ();
            type Ingress = KernelContext;
            fn create(shared: &Self::Shared) -> Self {
                Self {
                    futex: Arc::clone(&shared.0),
                    parked: Arc::clone(&shared.1),
                    resumed_futex: Arc::clone(&shared.2),
                    drop_control_quantum: shared.3,
                }
            }
            fn publish_ingress(
                &mut self,
                _: &mut Lane<BlockedSeat, BlockedBinding>,
                binding: &Arc<BlockedBinding>,
                _: ProbeTask,
                _: ExecutionGeneration,
            ) -> Result<KernelContext, TrapError> {
                let context = binding
                    .kernel_binding
                    .capture(binding.thread.tid)
                    .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
                if self.drop_control_quantum
                    && context
                        .thread()
                        .scheduler_control_quantum(context.thread().key())
                        .map_err(|e| TrapError::Hypervisor(e.to_string()))?
                        .is_some()
                {
                    let _ = context
                        .thread()
                        .finish_scheduler_control_quantum(context.thread().key())
                        .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
                }
                Ok(context)
            }
            fn retire_terminal_blocked(
                &mut self,
                lane: &mut Lane<BlockedSeat, BlockedBinding>,
                _binding: &Arc<BlockedBinding>,
                _: ProbeTask,
                ingress: &KernelContext,
                submission: &mut ExecutorSubmissionContext<'_>,
            ) -> Result<Option<ExecutorExit>, TrapError> {
                if !ingress
                    .thread()
                    .control_slot()
                    .terminal_requested(&ingress.lifecycle_page())
                {
                    return Ok(None);
                }
                super::cancel_terminal_blocked_lease(submission, ingress, false)?;
                ingress
                    .kernel()
                    .exit_thread(ingress, None)
                    .map_err(|e| TrapError::Hypervisor(format!("{e:?}")))?;
                lane.publish_exit(())?;
                Ok(Some(ExecutorExit::Exited))
            }
            fn resume_blocked(
                &mut self,
                lane: &mut Lane<BlockedSeat, BlockedBinding>,
                binding: &Arc<BlockedBinding>,
                _: ProbeTask,
                submission: &mut ExecutorSubmissionContext<'_>,
            ) -> Result<ExecutorExit, TrapError> {
                let context = binding
                    .kernel_binding
                    .capture(binding.thread.tid)
                    .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
                // Pre-fix SoftA64ExitService::resume_blocked called
                // `resume_blocked_lease` unconditionally even under
                // `terminal_requested` or an unready control quantum.
                let _ = super::resume_blocked_lease(submission, &context)?;
                self.resumed_futex.fetch_add(1, Ordering::AcqRel);
                context
                    .kernel()
                    .exit_thread(&context, None)
                    .map_err(|e| TrapError::Hypervisor(format!("{e:?}")))?;
                lane.publish_exit(())?;
                Ok(ExecutorExit::Exited)
            }
            fn signal_pending_at_entry(
                &self,
                _: &Lane<BlockedSeat, BlockedBinding>,
                _: &KernelContext,
            ) -> bool {
                false
            }
            fn retarget_loaded_exec(
                &mut self,
                _: &mut BlockedSeat,
                _: &Arc<BlockedBinding>,
                _: &Arc<BlockedBinding>,
                _successor_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
            ) -> Result<(), TrapError> {
                no_guest()
            }
            fn root_exit_terminal(
                &self,
                _: carrick_sched_core::process::TerminationStatus,
                _: usize,
            ) -> Result<(), TrapError> {
                no_guest()
            }
        }

        let seed = match mode {
            ControlMode::ClosingHostFutex => 41183,
            ControlMode::OpenControlThenRealWake => 41184,
            ControlMode::MissingControlQuantumFailsClosed => 41185,
        };
        let (kernel, root) = bootstrap(seed);
        let _sibling = sibling(&kernel, &root, seed + 1);
        let mm = root.shared().mm().id();
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x4000)
        else {
            unreachable!("the test image is AArch64");
        };
        let mut cpu = (*cpu).clone();
        cpu.mm_generation = mm.raw();
        cpu.asid_generation = mm.raw();
        let state = MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(cpu),
            mm,
            asid_generation: mm.raw(),
        };
        let futex = Arc::new(FutexTable::new());
        let entries = Arc::new(AtomicUsize::new(0));
        let resumed_futex = Arc::new(AtomicUsize::new(0));
        let (parked_tx, parked_rx) = mpsc::channel();
        let pool = assemble_carrier_root_pool::<BlockedSeat, BlockedBinding>(
            &root,
            CarrierRootPoolConfig {
                seats: Arc::new(BlockedSeats {
                    entries: Arc::clone(&entries),
                }),
                cpu_count: 1,
                state: state.clone(),
                max_loaded_exits: 16,
                max_idle_exits: 16,
                #[cfg(feature = "carrier-pool-test-control")]
                loaded_pre_entry_hook: None,
                #[cfg(feature = "carrier-pool-test-control")]
                injected_death: None,
            },
            {
                let root_key = root.thread().key();
                let kernel_binding = root.task_binding();
                move |state, _| {
                    Ok(BlockedBinding {
                        identity: TaskLoadIdentity {
                            abi: LinuxGuestAbi::Aarch64,
                            version: 1,
                            mm: state.mm,
                            asid_generation: state.asid_generation,
                        },
                        thread: root_key,
                        kernel_binding,
                        loaded: Mutex::new(None),
                    })
                }
            },
            {
                let futex = Arc::clone(&futex);
                let resumed_futex = Arc::clone(&resumed_futex);
                move |_| {
                    Ok((
                        Arc::clone(&futex),
                        Arc::new(Mutex::new(Some(parked_tx))),
                        Arc::clone(&resumed_futex),
                        mode == ControlMode::MissingControlQuantumFailsClosed,
                    ))
                }
            },
        )
        .expect("assemble pool");

        let executors = ExecutorPool::start(
            ExecutorPoolConfig {
                bound_workers: 1,
                spare_executors: 0,
                vcpu_ceiling: 1,
                reserve: 0,
            },
            Arc::clone(&pool.scheduler),
            Arc::clone(&pool.factory),
            Arc::clone(&pool.directory),
            ExecutorBoundaryAudit,
        )
        .expect("start pool");

        let start_gate = root
            .thread()
            .take_opened_start_gate(pool.generation)
            .expect("start gate");
        let proof = TaskActivationProof::validate(
            &root,
            &state,
            pool.generation,
            pool.binding.load_identity(),
            start_gate,
        )
        .expect("activation proof");
        pool.dormant
            .activate(&pool.scheduler, Arc::clone(root.thread()), proof)
            .expect("activate host leader");

        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("root thread must enter and prepare FutexWait continuation");

        // Wait until the executor settles the thread into `Blocked`.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !matches!(
            root.thread().execution_state(),
            ThreadExecutionState::Blocked {
                continuation: Some(_),
                ..
            }
        ) {
            assert!(
                std::time::Instant::now() < deadline,
                "root thread did not settle into Blocked(FutexWait): {:?}",
                root.thread().execution_state()
            );
            std::thread::yield_now();
        }
        assert_eq!(entries.load(Ordering::Acquire), 1);

        match mode {
            ControlMode::ClosingHostFutex => {
                root.thread().control_slot().request_host_exit();
                root.lifecycle_page()
                    .publish_exit_wait(carrick_core_abi::EntryMmKey::from_raw(mm.raw()), 0x9000);
                let woken =
                    crate::vcpu_loop::threads::wake_native_terminal_members(&root, &pool.scheduler)
                        .expect("wake closing host-blocked leader");
                assert_eq!(woken, 1);
                let completion = pool
                    .completed
                    .recv_timeout(Duration::from_secs(5))
                    .expect("Closing host-blocked leader completion");
                assert_eq!(
                    completion,
                    Ok(()),
                    "Closing wake_control on host-blocked FutexWait must retire cleanly without MissingContinuation"
                );
                assert_eq!(resumed_futex.load(Ordering::Acquire), 0);
                assert!(
                    root.task_binding()
                        .capture(root.thread().key().tid)
                        .is_err(),
                    "Closing host-blocked leader must retire from kernel graph"
                );
            }
            ControlMode::OpenControlThenRealWake => {
                let blocked_gen = root.thread().execution_state().generation().unwrap();
                pool.scheduler
                    .wake_control(root.thread().key())
                    .expect("non-terminal wake_control");
                // The control quantum must return the thread to Blocked with a
                // new generation and its Enrolled FutexWait continuation intact.
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !matches!(
                    root.thread().execution_state(),
                    ThreadExecutionState::Blocked {
                        generation,
                        continuation: Some(_),
                        ..
                    } if generation > blocked_gen
                ) {
                    if let Ok(done) = pool.completed.try_recv() {
                        panic!(
                            "Open wake_control on host-blocked FutexWait must re-park cleanly, not terminate: {done:?}"
                        );
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "Open wake_control did not re-park root thread cleanly: {:?}",
                        root.thread().execution_state()
                    );
                    std::thread::yield_now();
                }
                assert_eq!(resumed_futex.load(Ordering::Acquire), 0);
                // Now fire the real futex wake: the preserved continuation must
                // resume cleanly and complete the run.
                let woken = futex.wake(0x7000_1000, 1);
                assert_eq!(
                    woken, 1,
                    "preserved FutexWait waiter must be woken by futex.wake"
                );
                let completion = pool
                    .completed
                    .recv_timeout(Duration::from_secs(5))
                    .expect("post-futex-wake completion");
                assert_eq!(completion, Ok(()));
                assert_eq!(resumed_futex.load(Ordering::Acquire), 1);
            }
            ControlMode::MissingControlQuantumFailsClosed => {
                pool.scheduler
                    .wake_control(root.thread().key())
                    .expect("wake without retained control quantum");
                let completion = pool
                    .completed
                    .recv_timeout(Duration::from_secs(5))
                    .expect("negative-control completion");
                let err = completion.expect_err(
                    "unready continuation without Closing or control_quantum must fail closed",
                );
                assert!(
                    err.contains("MissingContinuation"),
                    "expected MissingContinuation refusal, got: {err}"
                );
                assert_eq!(resumed_futex.load(Ordering::Acquire), 0);
            }
        }
        assert_eq!(entries.load(Ordering::Acquire), 1);
        if mode == ControlMode::MissingControlQuantumFailsClosed {
            let shutdown_err = executors
                .shutdown()
                .expect_err("failed worker must surface MissingContinuation on pool shutdown");
            assert!(
                shutdown_err.to_string().contains("MissingContinuation"),
                "unexpected shutdown error: {shutdown_err}"
            );
        } else {
            executors.shutdown().expect("shutdown pool");
        }
    }
}
