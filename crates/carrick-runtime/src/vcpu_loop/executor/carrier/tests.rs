//! The neutral executor against a seat that is not x86's: its task identity
//! is a foreign type, its image is an AArch64 one, and it records every hook
//! the executor forwards. The executor under test is the production
//! [`CarrierExecutor`], driven through [`PersistentExecutor`]; only the seat,
//! the binding and the exit service are doubles, so this runs on every host.

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, mpsc};

use carrick_abi::LinuxGuestAbi;
use carrick_hal::carrier::{ArmCell, ArmedEntry, CarrierWatchdog, KickCustody};
use carrick_hal::guest_arch_binding::core_arch::CpuId;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{ArmedKick, CarrierCpu, ThreadId, TrapError};
use carrick_kernel::kernel::continuation::test_support::{bootstrap, publish};
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, ExecutorId, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{KernelContext, Scheduler};

use super::super::binding::TaskLoadIdentity;
use super::super::settlement::RunnableTask;
use super::super::{ExecutorExit, ExecutorSubmissionContext, PersistentExecutor};
use super::{
    CarrierExecutor, CarrierSeat, CarrierSeatFactory, IdleStop, IsaExitService, IsaTaskBinding,
    Lane, LoadedOwner, LoadedStop,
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
}

type Log = Arc<Mutex<Vec<Event>>>;

fn record(log: &Log, event: Event) {
    log.lock().expect("probe log").push(event);
}

fn taken(log: &Log) -> Vec<Event> {
    std::mem::take(&mut *log.lock().expect("probe log"))
}

#[derive(Clone, Default)]
struct ProbeKick;

impl carrick_hal::VcpuKickDyn for ProbeKick {
    fn kick(&self) {}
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

/// A CPU that is never entered: these witnesses stop at load and save.
struct ProbeCpu(ArmCell);

impl CarrierCpu for ProbeCpu {
    type Image = ();
    type Reg = ();
    type SysReg = ();
    type Kick = ProbeKick;
    type Watchdog = ProbeWatchdog;
    type Exit = ();

    fn for_current_thread_kick() -> ProbeKick {
        ProbeKick
    }
    fn read_image(&self) -> Result<(), TrapError> {
        Ok(())
    }
    fn write_image(&mut self, (): &()) -> Result<(), TrapError> {
        Ok(())
    }
    fn arm_cell(&self) -> &ArmCell {
        &self.0
    }
    fn run(&mut self, _: ArmedEntry<'_, ProbeKick>) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor("the probe CPU has no guest".into()))
    }
    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        Ok(())
    }
    fn arm_run_kick(&mut self, _: &ProbeKick, _: KickCustody) -> Result<(), TrapError> {
        Ok(())
    }
    fn disarm_run_kick(_: &ProbeKick, _: KickCustody) {}
    fn physical_slot(&self) -> Option<CpuId> {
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

struct ProbeSeat {
    cpu: ProbeCpu,
    log: Log,
    /// The one ASID generation this seat refuses to invalidate.
    refused_asid: Option<AsidGeneration>,
    /// Whether the hardware lost the loaded task's identity.
    hardware_drifted: bool,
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
    type IdleStopped = ();

    fn physical_slot(&self) -> Option<CpuId> {
        None
    }
    fn can_save_loaded_leader(&self, _: ProbeTask) -> Result<bool, TrapError> {
        Ok(true)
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
        no_guest()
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

    fn note_bound_cpu(&mut self, cpu: Option<u32>) {
        record(&self.log, Event::BoundCpu(cpu));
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

impl IsaExitService<ProbeSeat, ProbeBinding> for ProbeService {
    type Shared = ();
    type RunExit = ();
    type Ingress = ();

    fn create((): &()) -> Self {
        Self
    }
    fn publish_ingress(
        &mut self,
        _: &mut Lane<ProbeSeat, ProbeBinding>,
        _: &Arc<ProbeBinding>,
        _: ProbeTask,
        _: ExecutionGeneration,
    ) -> Result<(), TrapError> {
        no_guest()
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
    fn service_loaded_stop(
        &mut self,
        _: &mut Lane<ProbeSeat, ProbeBinding>,
        _: &Arc<ProbeBinding>,
        _: ProbeTask,
        _: ExecutionGeneration,
        (): (),
        (): (),
        _: usize,
        _: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<LoadedStop, TrapError> {
        no_guest()
    }
    fn service_idle_stop(
        &mut self,
        _: &mut Lane<ProbeSeat, ProbeBinding>,
        (): (),
    ) -> Result<IdleStop, TrapError> {
        no_guest()
    }
    fn retarget_loaded_exec(
        &mut self,
        _: &mut ProbeSeat,
        _: &Arc<ProbeBinding>,
        _: &Arc<ProbeBinding>,
    ) -> Result<(), TrapError> {
        no_guest()
    }
}

struct Probe {
    executor: CarrierExecutor<ProbeSeat, ProbeBinding>,
    binding: Arc<ProbeBinding>,
    context: KernelContext,
    lease: ThreadExecutionLease,
    log: Log,
    /// Keeps the run's completion channel open for the executor's drop.
    _completed: mpsc::Receiver<Result<(), String>>,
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
    let (completed, receiver) = mpsc::channel();
    let executor = CarrierExecutor {
        lane: Lane {
            seat: ProbeSeat {
                cpu: ProbeCpu(ArmCell::new()),
                log: Arc::clone(&log),
                refused_asid: None,
                hardware_drifted: false,
            },
            idle_kick: ProbeKick,
            idle_armed: None,
            completed,
            loaded_exits: Arc::new(AtomicUsize::new(0)),
            idle_exits: Arc::new(AtomicUsize::new(0)),
            total_exits: Arc::new(AtomicUsize::new(0)),
            max_loaded_exits: usize::MAX,
            max_idle_exits: usize::MAX,
            scheduler: Arc::new(Scheduler::new(kernel)),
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
    Probe {
        executor,
        binding,
        context,
        lease,
        log,
        _completed: receiver,
    }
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
