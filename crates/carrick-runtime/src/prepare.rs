//! Phased run lifecycle: [`resolve_plan`] → [`Runtime::prepare`] →
//! [`PreparedRun::execute`].
//!
//! `prepare` builds the whole container — rootfs, mounts, network, policy,
//! stdio — and hands back a [`PreparedRun`] that boots it exactly once.
//! [`RuntimeExtensions`] are applied between dispatcher construction and
//! boot; after `prepare` returns nothing can be added (the extensions were
//! moved in), and `execute(self)` consumes the run.
//!
//! # Rollback
//!
//! Every `?` inside `prepare` drops the locals built so far, and each of them
//! undoes its own publication: the `Arc<Container>` drops its PID namespace
//! region back to the arena; the `Arc<RuntimeNetwork>` destroys its namespace
//! lease; a fresh [`HostFsBackend`] reclaims its scratch `TempDir` (layers,
//! seeded `/etc/*` and all); [`InteractiveSession`] restores fds 0–2; bind,
//! rosetta and extension mounts live in the dispatcher's own mount table.
//! An ATTACHED overlay (`LaunchContext::exec_overlay` or a managed
//! container's `<registry>/<id>/scratch`) is never removed here — the
//! registry owns it and `carrick rm` reaps it — and its `scratch_path`
//! record is written only after the overlay exists, so a failed preparation
//! publishes nothing. The host process title remains carrier-scoped; guest
//! UTS and network state are already final on the unpublished `Container`.

use std::path::PathBuf;
use std::sync::Arc;

use camino::Utf8PathBuf;
use carrick_spec::{FsBackendKind, InitialIdentity, PidMode, Platform, RunSpec, StdioMode};

#[cfg(target_os = "macos")]
use crate::execute::rosetta_license_notice;
use crate::execute::{
    HostRootLayout, cached_lower_enabled, detached_stable_scratch_path, effective_guest_hostname,
    install_rosetta_mounts, prepare_host_root, record_detached_scratch, seed_guest_baseline,
};
use crate::execute::{
    entrypoint_not_executable_result, entrypoint_not_found_result, is_entrypoint_not_executable,
    is_entrypoint_not_found,
};
use crate::interactive_supervisor::InteractiveSession;
#[cfg(feature = "platform-macos")]
use crate::runtime::{RunElfExecutionOptions, run_elf_from_dispatcher_debug_on};
use carrick_kernel::dispatch::{StdioSink, SyscallDispatcher};
use carrick_kernel::kernel::container::LaunchContext;
use carrick_kernel::network::RuntimeNetwork;
use carrick_kernel::page_profile::ExecutionBackend;
use carrick_kernel::run_result::{RunResult, RuntimeError};
use carrick_vfs::fs_backend::{FsBackend, HostFsBackend};
use carrick_vfs::{BindVfs, HostResolverSnapshot, Vfs};

/// Only these x86 Linux requests may use the temporary host semantic venue.
/// A portal exit is not itself authority to run a host dispatcher operation:
/// all guest MM, identity, signal, wait, and IPC calls remain with CPL0.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn classify_initial_x86_forward(
    native: carrick_abi::NativeNr,
    args: [u64; 6],
) -> crate::vcpu_loop::executor::carrier::forward::ForwardClass {
    use crate::vcpu_loop::executor::carrier::forward::ForwardClass::{Host, Refuse};
    use carrick_syscall_abi::syscall_x86_64::{canonical_x86_64, normalize_legacy};
    // Apply crossing policy to the same canonical operation seen by the ring.
    let canonical = normalize_legacy(native, args)
        .map(|(canonical, _)| canonical)
        .or_else(|| canonical_x86_64(native));
    if !canonical
        .is_some_and(|nr| carrick_personality_linux::crossing::HostCrossingSet::X86.is_allowed(nr))
    {
        return Refuse("unclassified");
    }
    Host("host_crossing")
}

#[cfg(all(test, feature = "platform-linux", target_arch = "x86_64"))]
mod initial_x86_forward_tests {
    use super::classify_initial_x86_forward;
    use crate::vcpu_loop::executor::carrier::forward::ForwardClass;
    use carrick_abi::NativeNr;

    #[test]
    fn only_explicit_host_crossings_reach_host_semantics() {
        let classify = |nr, fd| classify_initial_x86_forward(NativeNr(nr), [fd, 0, 0, 0, 0, 0]);
        assert_eq!(classify(1, 1), ForwardClass::Host("host_crossing"));
        assert_eq!(classify(1, 2), ForwardClass::Host("host_crossing"));
        assert_eq!(classify(1, 3), ForwardClass::Host("host_crossing"));
        assert_eq!(classify(9, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(10, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(11, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(39, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(13, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(7, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(
            classify_initial_x86_forward(NativeNr(7), [0, 3, 0, 0, 0, 0]),
            ForwardClass::Refuse("unclassified")
        );
        assert_eq!(classify(62, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(57, 0), ForwardClass::Refuse("unclassified"));
        // Legacy paths use the crossing policy of their canonical owners.
        for legacy in [2, 21, 82, 83, 84, 85, 86, 87, 88, 89, 90, 92, 94, 133] {
            assert_eq!(classify(legacy, 0), ForwardClass::Host("host_crossing"));
        }
        assert_eq!(classify(160, 0), ForwardClass::Refuse("unclassified"));
        assert_eq!(classify(999, 0), ForwardClass::Refuse("unclassified"));
    }
}

pub struct Runtime;

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
mod host_pool_exports {
    use super::RunResult;
    use std::sync::Arc;

    pub use crate::vcpu_loop::executor::carrier::forward::ForwardAuthorityRefusal;

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub use crate::vcpu_loop::executor::cpl0::fixture_capture_forward_serving_host_file;

    pub struct PreparedCpl0PoolOutcome<
        M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
        Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo = M,
    > {
        pub run: RunResult,
        /// Raw status received from the executor's published owned exit.
        #[cfg(feature = "carrier-pool-test-control")]
        pub published_owned_exit_status: Option<i32>,
        /// `ExecutorPoolEvent::SettledRunnable` settlements recorded by the
        /// production executor pool during this run (host fairness preemptions
        /// and yields on the loaded carrier lane).
        #[cfg(feature = "carrier-pool-test-control")]
        pub settled_runnable_count: usize,
        pub physical: Arc<carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>>,
        pub fault_record: Option<carrick_x86::FaultDoorbellRecord>,
        /// An executor that died after the guest's exit was already the run's
        /// result (#2420): the death does not unsay the exit, but it is a broken
        /// teardown, never silent (#3249: a CPU detaching on a child root whose
        /// binding an exit crossing had dropped).
        pub teardown_death: Option<String>,
    }

    pub type PreparedKvmPoolOutcome =
        PreparedCpl0PoolOutcome<carrick_vmm_kvm::carrier_cpu::KvmCpuIo, carrick_vmm_kvm::KvmVm>;
}

#[cfg(all(
    feature = "platform-linux",
    feature = "test-support",
    target_arch = "x86_64"
))]
#[doc(hidden)]
pub use host_pool_exports::fixture_capture_forward_serving_host_file;
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub use host_pool_exports::{
    ForwardAuthorityRefusal, PreparedCpl0PoolOutcome, PreparedKvmPoolOutcome,
};

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
trait Cpl0PhysicalDebugTarget: Send + Sync + 'static {
    fn capture_physical_state(&self)
    -> carrick_x86_cpl0_host::cpl0_boot::ProductionPhysicalCapture;
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl<M, Mem> Cpl0PhysicalDebugTarget
    for carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    fn capture_physical_state(
        &self,
    ) -> carrick_x86_cpl0_host::cpl0_boot::ProductionPhysicalCapture {
        carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory::capture_physical_state(self)
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[derive(Default)]
struct KvmPhysicalDebug {
    physical: std::sync::OnceLock<Arc<dyn Cpl0PhysicalDebugTarget>>,
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl KvmPhysicalDebug {
    fn attach<M, Mem>(
        &self,
        physical: &Arc<carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>>,
    ) where
        M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
        Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
    {
        let target: Arc<dyn Cpl0PhysicalDebugTarget> = Arc::clone(physical) as _;
        if self.physical.set(target).is_ok() {
            physical.attach_debug();
        }
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub struct PreparedCpl0PoolFailure<
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo = M,
> {
    pub error: RuntimeError,
    pub authority_refusals: Vec<ForwardAuthorityRefusal>,
    pub physical: Option<Arc<carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>>>,
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub type PreparedKvmPoolFailure =
    PreparedCpl0PoolFailure<carrick_vmm_kvm::carrier_cpu::KvmCpuIo, carrick_vmm_kvm::KvmVm>;

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl<M, Mem> std::fmt::Debug for PreparedCpl0PoolFailure<M, Mem>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedCpl0PoolFailure")
            .field("error", &self.error)
            .field("authority_refusals", &self.authority_refusals)
            .field("has_physical", &self.physical.is_some())
            .finish()
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl<M, Mem> std::fmt::Display for PreparedCpl0PoolFailure<M, Mem>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl<M, Mem> From<RuntimeError> for PreparedCpl0PoolFailure<M, Mem>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    fn from(error: RuntimeError) -> Self {
        Self {
            error,
            authority_refusals: Vec::new(),
            physical: None,
        }
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl<M, Mem> From<carrick_hal::TrapError> for PreparedCpl0PoolFailure<M, Mem>
where
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
{
    fn from(error: carrick_hal::TrapError) -> Self {
        Self::from(RuntimeError::from(error))
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
impl carrick_kernel::kernel::debug::PhysicalCaptureProvider for KvmPhysicalDebug {
    fn capture(&self) -> carrick_kernel::kernel::debug::PhysicalCapture {
        let Some(physical) = self.physical.get() else {
            return carrick_kernel::kernel::debug::PhysicalCapture {
                zone_census: String::new(),
                vcpus: Vec::new(),
                host_threads: Vec::new(),
                unavailable: vec![
                    "kvm physical carrier still preparing before worker handoff".to_owned(),
                ],
            };
        };
        let capture = physical.capture_physical_state();
        carrick_kernel::kernel::debug::PhysicalCapture {
            zone_census: capture.zone_census,
            vcpus: capture.vcpus,
            host_threads: Vec::new(),
            unavailable: capture.unavailable,
        }
    }
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
type PreparedKvmDebugServer = (
    carrick_kernel::kernel::KernelDebugServer,
    Arc<KvmPhysicalDebug>,
);

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
fn install_kvm_debug_server(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    scope: &carrick_kernel::kernel::CarrierScopeId,
) -> Option<PreparedKvmDebugServer> {
    let context = dispatcher.capture_one_task_context().ok()?;
    let physical_debug = Arc::new(KvmPhysicalDebug::default());
    let provider: Arc<dyn carrick_kernel::kernel::debug::PhysicalCaptureProvider> =
        Arc::clone(&physical_debug) as _;
    let server = carrick_kernel::kernel::KernelDebugServer::install(
        Arc::clone(context.kernel()),
        scope.as_str(),
        Some(provider),
    )?;
    Some((server, physical_debug))
}

/// The run-scoped debug endpoint of a KVM pool entered without a prepared
/// launch: the integration fixtures, whose dispatcher carries the shared
/// reference-model stamp rather than a run identity. They publish under the
/// scope a carrier takes (`CARRICK_RUN_ID`, else a random one), so
/// `carrick debug zonedump --run-id` reaches a stamped test child exactly as
/// it reaches a production run.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
fn install_unprepared_cpl0_debug_server(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
) -> Result<Option<PreparedKvmDebugServer>, RuntimeError> {
    let scope = carrick_kernel::kernel::CarrierScopeId::from_process_env_or_random()?;
    Ok(install_kvm_debug_server(dispatcher, &scope))
}

/// Run a booted CPL0 carrier's production executor pool: the one entry KVM
/// and the soft x86 CPU share (#4010). The neutral pool owner chooses each
/// worker's runnable or idle lane and the shared idle issuer settles every
/// stopped peer; the carrier supplies only CPU creation, entry, kicks and
/// ISA frames through [`ProductionCpl0Carrier`].
///
/// [`ProductionCpl0Carrier`]: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub fn try_run_prepared_cpl0_pool<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    machine: C,
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    max_traps: usize,
) -> PreparedCpl0PoolResult<C> {
    let debug_server = install_unprepared_cpl0_debug_server(&dispatcher)?;
    run_prepared_cpl0_pool_with_debug(
        machine,
        root_context,
        dispatcher,
        max_traps,
        debug_server,
        #[cfg(feature = "carrier-pool-test-control")]
        Cpl0PoolTestControl::default(),
        None,
    )
}

/// Run the production KVM pool with one fixture callback at the loaded
/// lane's armed pre-entry boundary.
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub fn try_run_prepared_kvm_pool_with_loaded_pre_entry_hook(
    machine: carrick_vmm_kvm::cpl0_boot::Cpl0Carrier,
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    loaded_exits: usize,
    idle_exits: usize,
    hook: KvmLoadedPreEntryHook,
) -> Result<PreparedKvmPoolOutcome, PreparedKvmPoolFailure> {
    let debug_server = install_unprepared_cpl0_debug_server(&dispatcher)?;
    run_prepared_cpl0_pool_with_debug(
        machine,
        root_context,
        dispatcher,
        loaded_exits.max(idle_exits),
        debug_server,
        KvmPoolTestControl {
            loaded_pre_entry_hook: Some(hook),
            ..KvmPoolTestControl::default()
        },
        Some((loaded_exits, idle_exits)),
    )
}

/// What a real KVM executor did when its loaded run root was retargeted to
/// a committed `execve` successor (#2142).
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
#[derive(Debug)]
pub struct KvmExecRetargetWitness {
    /// Retargeting while the predecessor still owns its terminal role.
    pub untransferred_refusal: Option<String>,
    /// Retargeting the loaded root with a lease generation one past the
    /// loaded one, before any transfer.
    pub newer_generation_refusal: Option<String>,
    /// The loaded binding and every executor's root binding still name the
    /// predecessor after the mismatched-generation refusal.
    pub mismatch_keeps_custody: bool,
    /// The executor's loaded binding is the directory's successor record.
    pub loaded_follows_successor: bool,
    /// Every executor's root binding is the successor.
    pub root_follows_successor: bool,
    /// The predecessor's (thread, generation) still resolves a binding.
    pub predecessor_resolves: bool,
    /// Retargeting the loaded successor again, as if it were a predecessor.
    pub repeat_refusal: Option<String>,
    /// Retargeting the preempted root under its older lease generation,
    /// which its preemption rolled past.
    pub stale_generation_refusal: Option<String>,
    /// The loaded binding and every executor's root binding still name the
    /// predecessor after the stale-generation refusal.
    pub stale_keeps_custody: bool,
    /// The root's (pre-preemption, loaded) lease generations, raw.
    pub lease_generations: (u64, u64),
    /// The successor's issued (MM, ASID generation).
    pub successor_identity: (u64, u64),
    /// The (MM, ASID generation) the real vCPU save captured afterwards.
    pub saved_identity: (u64, u64),
}

/// Load the issued root on a real KVM executor, commit a Kernel exec for it,
/// and retarget the executor through the production
/// `retarget_exec_replacement`. The successor keeps the predecessor's
/// page-table root and CPU image under its new MM and ASID generation: the
/// successor image build is #1093 S4c, not this binding transfer.
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub fn witness_kvm_exec_retarget(
    machine: carrick_vmm_kvm::cpl0_boot::Cpl0Carrier,
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
) -> Result<KvmExecRetargetWitness, RuntimeError> {
    use crate::vcpu_loop::executor::{
        self, PersistentExecutor, PersistentExecutorFactory, PersistentTaskBinding,
        TaskBindingResolver,
    };
    use carrick_hal::guest_arch_binding::{GuestArchBinding, core_arch};
    use carrick_hal::threaded::{GuestCpuState, X86TaskCpuStateV1};
    use carrick_kernel::kernel::objects::MigratableTaskState;
    fn configuration(error: impl std::fmt::Display) -> RuntimeError {
        RuntimeError::Configuration(error.to_string())
    }
    let Cpl0RootPool {
        scheduler,
        state,
        generation,
        binding,
        directory,
        dormant,
        factory,
        ..
    } = assemble_cpl0_root_pool(
        machine,
        &root_context,
        dispatcher,
        16,
        None,
        KvmPoolTestControl::default(),
    )?;
    // The executor pool installs the directory as the scheduler's generation
    // observer at start, so a rollover re-keys the binding record.
    directory.install_scheduler(&scheduler)?;
    let kick = Arc::new(executor::WorkerKick::new(Arc::new(
        executor::ReceiptLog::default(),
    )));
    let registration = scheduler
        .register_executor_bound(
            kick as Arc<dyn carrick_kernel::kernel::ExecutorKick>,
            None,
            false,
        )
        .map_err(configuration)?;
    let mut backend = factory.create(&registration)?;
    let start_gate = root_context
        .thread()
        .take_opened_start_gate(generation)
        .ok_or_else(|| configuration("KVM root start gate absent"))?;
    let proof = executor::TaskActivationProof::validate(
        &root_context,
        &state,
        generation,
        binding.load_identity(),
        start_gate,
    )?;
    dormant.activate(&scheduler, Arc::clone(root_context.thread()), proof)?;
    let mut running = scheduler.take(&registration).map_err(configuration)?;
    let thread = running.thread_key();
    let authority = directory.take_submission_authority(thread, generation);
    let lease = running.take_lease();
    backend.load(&executor::RunnableTask {
        thread,
        generation,
        lease: &lease,
        binding: Arc::clone(&binding),
    })?;
    // Preempt the loaded root once through the production settlement: the
    // real vCPU save, the runnable-successor settlement that rolls its lease
    // generation (and re-keys its binding record), and a fresh claim and
    // load. The root then execs under its rolled-over lease, as #3654's
    // preempted root did.
    let saved = backend
        .save(lease)
        .map_err(|error| configuration(format!("preemption save: {error:?}")))?
        .into_lease();
    scheduler
        .restore_saved_lease(&mut running, saved)
        .map_err(|(error, _)| configuration(error))?;
    if let Some(authority) = authority {
        directory
            .restore_submission_authority(authority)
            .map_err(|_| configuration("preempted root authority restore refused"))?;
    }
    let preempted_generation = generation;
    scheduler
        .settle_runnable_successor(running)
        .map_err(configuration)?;
    let mut running = scheduler.take(&registration).map_err(configuration)?;
    let generation = running.generation();
    if running.thread_key() != thread || generation == preempted_generation {
        return Err(configuration(
            "preempted root did not return under a rolled lease",
        ));
    }
    let binding = directory.resolve(thread, generation)?;
    let authority = directory.take_submission_authority(thread, generation);
    let lease = running.take_lease();
    backend.load(&executor::RunnableTask {
        thread,
        generation,
        lease: &lease,
        binding: Arc::clone(&binding),
    })?;

    let kernel = Arc::clone(root_context.kernel());
    let prepared = kernel
        .prepare_exec_with_registry_id(
            &root_context,
            carrick_hal::ThreadId::synthetic_for_tests(root_context.thread().key().tid.raw()),
            kernel.issue_exec_mm().map_err(configuration)?,
            None,
        )
        .map_err(configuration)?;
    root_context
        .thread()
        .exit_from_executor(lease)
        .map_err(|(error, _)| configuration(error))?;
    let committed = kernel
        .commit_exec_transition(prepared, None)
        .map_err(configuration)?;
    let successor_context = committed.context().retain_exact();
    let successor_mm = successor_context.shared().mm().id();
    let predecessor = binding.arch();
    let successor_asid = predecessor.context().generation.raw().get() + 1;
    let committed = committed
        .attach_successor_asid_generation(successor_mm, successor_asid)
        .map_err(configuration)?;
    let GuestCpuState::X86_64V1(cpu) = &state.cpu else {
        return Err(configuration("KVM root published a non-x86 image"));
    };
    let successor_cpu = X86TaskCpuStateV1::new(
        *cpu.gprs(),
        cpu.rip(),
        cpu.rflags(),
        cpu.rsp(),
        cpu.cr0(),
        cpu.cr3(),
        cpu.cr4(),
        cpu.efer(),
        cpu.fs_base(),
        cpu.gs_base(),
        successor_mm.raw(),
        successor_asid,
        cpu.xsave().to_vec(),
        cpu.resume_payload().to_vec(),
    )?;
    let successor_generation = successor_context
        .thread()
        .publish_initial_task_state(MigratableTaskState {
            cpu: GuestCpuState::X86_64V1(Arc::new(successor_cpu)),
            mm: successor_mm,
            asid_generation: successor_asid,
        })
        .map_err(configuration)?;
    let successor_lease = successor_context
        .thread()
        .claim_runnable(running.executor())
        .map_err(configuration)?;
    let nonzero = |raw| {
        std::num::NonZeroU64::new(raw).ok_or_else(|| configuration("zero successor identity"))
    };
    let successor_arch = GuestArchBinding::x86(
        core_arch::TaskIdentity {
            execution: core_arch::ExecutionGeneration::new(nonzero(successor_generation.raw())?),
            ..predecessor.task()
        },
        core_arch::AddressContext {
            mm: core_arch::MmGeneration::new(successor_mm.nonzero()),
            generation: core_arch::ContextGeneration::new(nonzero(successor_asid)?),
            ..predecessor.context()
        },
    );

    // A lease generation the loaded task does not hold is refused before the
    // transfer check, and moves no custody.
    let newer_generation_refusal = backend
        .retarget_loaded_task(executor::LoadedExecRetarget {
            predecessor: carrick_kernel::kernel::objects::ExecutionGeneration::from_raw(
                generation.raw() + 1,
            ),
            successor: Arc::clone(&binding),
            successor_generation,
        })
        .err()
        .map(|error| error.to_string());
    let mismatch_keeps_custody = backend
        .loaded_binding()
        .is_some_and(|loaded| Arc::ptr_eq(loaded, &binding))
        && Arc::ptr_eq(&backend.root_binding()?, &binding);
    // The rolled-over root's older lease generation, the one #3654's stale
    // record still carried, is refused the same way.
    let stale_generation_refusal = backend
        .retarget_loaded_task(executor::LoadedExecRetarget {
            predecessor: preempted_generation,
            successor: Arc::clone(&binding),
            successor_generation,
        })
        .err()
        .map(|error| error.to_string());
    let stale_keeps_custody = backend
        .loaded_binding()
        .is_some_and(|loaded| Arc::ptr_eq(loaded, &binding))
        && Arc::ptr_eq(&backend.root_binding()?, &binding);
    let untransferred_refusal = backend
        .retarget_loaded_task(executor::LoadedExecRetarget {
            predecessor: generation,
            successor: Arc::clone(&binding),
            successor_generation,
        })
        .err()
        .map(|error| error.to_string());
    let (replacement, _) = executor::retarget_exec_replacement(
        &scheduler,
        directory.as_ref(),
        &mut backend,
        &mut running,
        executor::ExecRetargetPredecessor {
            binding: &binding,
            thread,
            generation,
            authority,
        },
        executor::PendingExecReplacement::cpl0(committed, successor_arch)?,
        successor_lease,
    );
    let successor = replacement.binding;
    if let Some(authority) = replacement.authority {
        directory
            .restore_submission_authority(authority)
            .map_err(|_| configuration("successor authority restore refused"))?;
    }
    let loaded_follows_successor = backend
        .loaded_binding()
        .is_some_and(|loaded| Arc::ptr_eq(loaded, &successor));
    let root_follows_successor = Arc::ptr_eq(&backend.root_binding()?, &successor);
    let predecessor_resolves = directory.resolve(thread, generation).is_ok();
    let repeat_refusal = backend
        .retarget_loaded_task(executor::LoadedExecRetarget {
            predecessor: successor_generation,
            successor: Arc::clone(&successor),
            successor_generation,
        })
        .err()
        .map(|error| error.to_string());
    let lease = running.take_lease();
    let saved = backend
        .save(lease)
        .map_err(|error| configuration(format!("successor save: {error:?}")))?
        .into_lease();
    let saved_state = saved
        .task_state_for_restore(
            carrick_abi::LinuxGuestAbi::X86_64,
            1,
            successor_mm,
            successor_asid,
        )
        .map_err(configuration)?;
    let GuestCpuState::X86_64V1(saved_cpu) = &saved_state.cpu else {
        return Err(configuration("KVM save produced a non-x86 image"));
    };
    let saved_identity = (saved_cpu.mm_generation(), saved_cpu.asid_generation());
    scheduler
        .restore_saved_lease(&mut running, saved)
        .map_err(|(error, _)| configuration(error))?;
    let successor_thread = running.thread_key();
    scheduler.settle_exited(running).map_err(configuration)?;
    directory.retire(successor_thread, successor_generation);
    backend.destroy()?;
    scheduler
        .unregister_executor(&registration)
        .map_err(configuration)?;
    scheduler.close();
    Ok(KvmExecRetargetWitness {
        untransferred_refusal,
        loaded_follows_successor,
        root_follows_successor,
        predecessor_resolves,
        repeat_refusal,
        newer_generation_refusal,
        mismatch_keeps_custody,
        stale_generation_refusal,
        stale_keeps_custody,
        lease_generations: (preempted_generation.raw(), generation.raw()),
        successor_identity: (successor_mm.raw(), successor_asid),
        saved_identity,
    })
}

#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub type KvmLoadedPreEntryHook =
    crate::vcpu_loop::executor::carrier::LoadedPreEntryHook<carrick_vmm_kvm::KvmKickHandle>;

/// A worker death the KVM pool injects for test control (#2420).
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub use crate::vcpu_loop::executor::carrier::InjectedExecutorDeath as KvmInjectedExecutorDeath;

/// Which off-loaded-root CPL0 boundary a test-control probe should kick (#2962).
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmOffRootKickTarget {
    /// Physical `WORK_PORT` crossing while CR3 stands on `maintenance_root`.
    MaintenanceRoot,
    /// Physical `NATIVE_CHILD_RETIRE_PORT` crossing on the retiring child's root.
    RetiredChildRoot,
}

/// Real-KVM observation captured on the CPU right after an off-root kick.
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvmOffRootKickObservation {
    pub target: KvmOffRootKickTarget,
    pub expected_root: carrick_hal::guest_arch_binding::core_arch::RootGpa,
    pub stopped_root: carrick_hal::guest_arch_binding::core_arch::RootGpa,
    pub exit_is_kick: bool,
    pub state_is_none: bool,
    pub child_binding_present: bool,
    pub can_save_loaded: bool,
    pub retained_loaded_custody: bool,
}

/// Request and record one deterministic kick on the next actual entry of the
/// same loaded CPU after each selected off-root boundary (#2962).
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
#[derive(Clone, Debug)]
pub struct KvmOffRootKickProbe {
    pub arm_maintenance_root: bool,
    pub arm_retired_child_root: bool,
    observations: Arc<std::sync::Mutex<Vec<KvmOffRootKickObservation>>>,
}

#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
impl KvmOffRootKickProbe {
    pub fn new(arm_maintenance_root: bool, arm_retired_child_root: bool) -> Self {
        Self {
            arm_maintenance_root,
            arm_retired_child_root,
            observations: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn record(&self, observation: KvmOffRootKickObservation) -> Result<(), String> {
        self.observations
            .lock()
            .map_err(|_| "off-root kick probe poisoned".to_string())?
            .push(observation);
        Ok(())
    }

    pub fn observations(&self) -> Vec<KvmOffRootKickObservation> {
        self.observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[doc(hidden)]
#[cfg(feature = "carrier-pool-test-control")]
pub use crate::vcpu_loop::executor::{
    GuestIdleEnterHook as KvmGuestIdleEnterHook, GuestIdleTestHooks as KvmGuestIdleTestHooks,
    GuestIdleWokenHook as KvmGuestIdleWokenHook,
};

#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub struct Cpl0PoolTestControl<K: carrick_hal::VcpuKickDyn + Clone + Send + Sync + 'static> {
    pub loaded_pre_entry_hook: Option<crate::vcpu_loop::executor::carrier::LoadedPreEntryHook<K>>,
    pub injected_death: Option<KvmInjectedExecutorDeath>,
    pub off_root_kick_probe: Option<KvmOffRootKickProbe>,
    pub inject_root_exec_fail_past_no_return: bool,
    pub guest_idle_hooks: Option<crate::vcpu_loop::executor::GuestIdleTestHooks>,
}

#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
impl<K: carrick_hal::VcpuKickDyn + Clone + Send + Sync + 'static> Clone for Cpl0PoolTestControl<K> {
    fn clone(&self) -> Self {
        Self {
            loaded_pre_entry_hook: self.loaded_pre_entry_hook.clone(),
            injected_death: self.injected_death,
            off_root_kick_probe: self.off_root_kick_probe.clone(),
            inject_root_exec_fail_past_no_return: self.inject_root_exec_fail_past_no_return,
            guest_idle_hooks: self.guest_idle_hooks.clone(),
        }
    }
}

#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
impl<K: carrick_hal::VcpuKickDyn + Clone + Send + Sync + 'static> Default
    for Cpl0PoolTestControl<K>
{
    fn default() -> Self {
        Self {
            loaded_pre_entry_hook: None,
            injected_death: None,
            off_root_kick_probe: None,
            inject_root_exec_fail_past_no_return: false,
            guest_idle_hooks: None,
        }
    }
}

/// Test control for the production KVM pool, compiled only into test
/// targets.
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub type KvmPoolTestControl = Cpl0PoolTestControl<carrick_vmm_kvm::KvmKickHandle>;

/// Run the production KVM pool under `test_control`.
#[doc(hidden)]
#[cfg(all(
    feature = "platform-linux",
    feature = "carrier-pool-test-control",
    target_arch = "x86_64"
))]
pub fn try_run_prepared_kvm_pool_with_test_control(
    machine: carrick_vmm_kvm::cpl0_boot::Cpl0Carrier,
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    max_traps: usize,
    test_control: KvmPoolTestControl,
) -> Result<PreparedKvmPoolOutcome, PreparedKvmPoolFailure> {
    let debug_server = install_unprepared_cpl0_debug_server(&dispatcher)?;
    run_prepared_cpl0_pool_with_debug(
        machine,
        root_context,
        dispatcher,
        max_traps,
        debug_server,
        test_control,
        None,
    )
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
type Cpl0ExecutorFactory<M, Mem> = crate::vcpu_loop::executor::carrier::CarrierExecutorFactory<
    carrick_x86_cpl0_host::cpl0_boot::ProductionCpuLease<M, Mem>,
    crate::vcpu_loop::executor::cpl0::Cpl0TaskBinding,
>;

/// The production CPL0 root, published dormant under its scheduler and
/// binding directory, with the executor factory that will run it.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
struct Cpl0RootPool<
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
> {
    vcpu_budget: usize,
    physical: Arc<carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>>,
    reporter: Arc<carrick_kernel::compat::CompatReporter>,
    stats: Arc<crate::vcpu_loop::executor::carrier::forward::ForwardStats>,
    dispatcher: Arc<std::sync::Mutex<carrick_kernel::dispatch::SyscallDispatcher>>,
    scheduler: Arc<carrick_kernel::kernel::Scheduler>,
    state: carrick_kernel::kernel::objects::MigratableTaskState,
    generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    binding: Arc<crate::vcpu_loop::executor::cpl0::Cpl0TaskBinding>,
    directory: Arc<crate::vcpu_loop::executor::cpl0::Cpl0TaskBindingDirectory>,
    dormant: crate::vcpu_loop::executor::PreparedTaskSubmission<
        crate::vcpu_loop::executor::cpl0::Cpl0TaskBinding,
    >,
    factory: Arc<Cpl0ExecutorFactory<M, Mem>>,
    completed: std::sync::mpsc::Receiver<
        Result<crate::vcpu_loop::executor::cpl0::InitialProcessExit, String>,
    >,
}

/// Hand a booted carrier's CPUs to the executor factory and publish its
/// issued root task dormant, ready for activation once executors exist.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
fn assemble_cpl0_root_pool<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    machine: C,
    root_context: &carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    max_traps: usize,
    lane_exit_budgets: Option<(usize, usize)>,
    #[cfg(feature = "carrier-pool-test-control")] test_control: Cpl0PoolTestControl<
        <C::CpuIo as carrick_hal::CarrierCpu>::Kick,
    >,
) -> Result<Cpl0RootPool<C::CpuIo, C::Memory>, RuntimeError> {
    use crate::vcpu_loop::executor;
    use carrick_hal::threaded::GuestCpuState;
    use carrick_kernel::kernel::objects::MigratableTaskState;
    let vcpu_budget = machine.vcpu_budget();
    let parts = machine.into_worker_parts(max_traps)?;
    let cpu_count = parts.cpu_count();
    let (root_cpu, physical) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let physical = Arc::new(physical);
    let reporter = Arc::new(carrick_kernel::compat::CompatReporter::default());
    let stats = Arc::new(executor::carrier::forward::ForwardStats::default());
    let dispatcher = Arc::new(std::sync::Mutex::new(dispatcher));
    let state = MigratableTaskState {
        cpu: GuestCpuState::X86_64V1(Arc::new(root_cpu.state().clone())),
        mm: root_context.shared().mm().id(),
        asid_generation: root_cpu.state().asid_generation(),
    };
    let (max_loaded_exits, max_idle_exits) = lane_exit_budgets.unwrap_or((max_traps, max_traps));
    let executor::carrier::CarrierRootPool {
        scheduler,
        generation,
        binding,
        directory,
        dormant,
        factory,
        completed,
    } = executor::carrier::assemble_carrier_root_pool(
        root_context,
        executor::carrier::CarrierRootPoolConfig {
            seats: Arc::clone(&physical),
            cpu_count,
            state: state.clone(),
            max_loaded_exits,
            max_idle_exits,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: test_control.loaded_pre_entry_hook,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: test_control.injected_death,
        },
        |state, generation| {
            executor::cpl0::Cpl0TaskBinding::new(
                root_context,
                state,
                root_cpu.binding(),
                generation,
            )
        },
        |binding| {
            let service = executor::cpl0::Cpl0ServiceShared::new(
                Arc::clone(&dispatcher),
                Arc::clone(&reporter),
                Arc::clone(&stats),
                Arc::clone(binding),
            )?;
            #[cfg(feature = "carrier-pool-test-control")]
            let service = service.with_off_root_kick_probe(test_control.off_root_kick_probe);
            #[cfg(feature = "carrier-pool-test-control")]
            let service = service.with_root_exec_fail_past_no_return(
                test_control.inject_root_exec_fail_past_no_return,
            );
            Ok(service)
        },
    )?;
    Ok(Cpl0RootPool {
        vcpu_budget,
        physical,
        reporter,
        stats,
        dispatcher,
        scheduler,
        state,
        generation,
        binding,
        directory,
        dormant,
        factory,
        completed,
    })
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[allow(clippy::too_many_arguments)]
fn settle_cpl0_pool_completion<
    M: carrick_x86_cpl0_host::carrier_cpu::CarrierCpuIo,
    Mem: carrick_x86_cpl0_host::carrier_memory::CarrierMemoryIo,
>(
    census: Result<(), std::io::Error>,
    completion: Result<
        Result<crate::vcpu_loop::executor::cpl0::InitialProcessExit, String>,
        std::sync::mpsc::RecvError,
    >,
    shutdown: Result<(), String>,
    executor_death: Option<carrick_kernel::kernel::ExecutorDeath>,
    exec_drain: Result<usize, carrick_hal::TrapError>,
    authority_refusals: Vec<ForwardAuthorityRefusal>,
    stats: &crate::vcpu_loop::executor::carrier::forward::ForwardStats,
    physical: Option<Arc<carrick_x86_cpl0_host::cpl0_boot::ProductionCpuFactory<M, Mem>>>,
) -> Result<
    (
        crate::vcpu_loop::executor::cpl0::InitialProcessExit,
        Option<String>,
    ),
    PreparedCpl0PoolFailure<M, Mem>,
> {
    let failure_with_drain =
        |error: RuntimeError, authority_refusals: Vec<ForwardAuthorityRefusal>| {
            let error = match &exec_drain {
                Ok(_) => error,
                Err(drain_error) => {
                    tracing::error!(
                        %drain_error,
                        "carrier-exit exec drain failed after CPL0 pool run failure"
                    );
                    RuntimeError::Configuration(format!(
                        "{error}; carrier-exit exec drain: {drain_error}"
                    ))
                }
            };
            PreparedCpl0PoolFailure {
                error,
                authority_refusals,
                physical: physical.clone(),
            }
        };
    census.map_err(|error| {
        failure_with_drain(
            RuntimeError::Configuration(format!("publish terminal census: {error}")),
            authority_refusals.clone(),
        )
    })?;
    let outcome = completion
        .map_err(|error| {
            failure_with_drain(
                RuntimeError::Configuration(format!("KVM executor completion: {error}")),
                authority_refusals.clone(),
            )
        })?
        .map_err(|error| {
            // A failed run never reaches the execution witness below, so its
            // forward refusals ride on the failure itself.
            let runtime_error = match stats.snapshot() {
                Ok((_, refusals)) if !refusals.is_empty() => {
                    RuntimeError::Configuration(format!("{error}; forward refusals {refusals:?}"))
                }
                _ => RuntimeError::Configuration(error),
            };
            failure_with_drain(runtime_error, authority_refusals.clone())
        })?;
    let teardown_death = match (shutdown, executor_death) {
        (Ok(()), _) => None,
        // The run's first completion was its guest exit. A worker that died
        // after it, while the run ended or at teardown, fails its own join
        // but does not unsay the exit: the death would have been the run's
        // result only by reaching the completion first (#2420). It rides on
        // the outcome instead.
        (Err(error), Some(death)) => {
            tracing::error!(%death, %error, "executor died after the guest exit was the run's result");
            Some(format!("{death}: {error}"))
        }
        (Err(error), None) => {
            return Err(failure_with_drain(
                RuntimeError::Configuration(error),
                authority_refusals,
            ));
        }
    };
    exec_drain.map_err(|error| PreparedCpl0PoolFailure {
        error: RuntimeError::from(error),
        authority_refusals: Vec::new(),
        physical,
    })?;
    Ok((outcome, teardown_death))
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_x86_cpl0_carrier<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    mut machine: C,
    image: &carrick_mem::x86_initial_image::X86InitialImage<'_>,
    argv: &[String],
    env: &[String],
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    max_traps: usize,
    debug_server: Option<PreparedKvmDebugServer>,
) -> Result<RunResult, RuntimeError> {
    load_prepared_cpl0_root(&mut machine, image, argv, env, &root_context, &dispatcher)?;
    run_prepared_cpl0_pool_with_debug(
        machine,
        root_context,
        dispatcher,
        max_traps,
        debug_server,
        #[cfg(feature = "carrier-pool-test-control")]
        Cpl0PoolTestControl::default(),
        None,
    )
    .map_err(|failure| failure.error)
    .map(|outcome| outcome.run)
}

/// Bind the kernel-issued root and install its image before any CPU runs.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
fn load_prepared_cpl0_root<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    machine: &mut C,
    image: &carrick_mem::x86_initial_image::X86InitialImage<'_>,
    argv: &[String],
    env: &[String],
    root_context: &carrick_kernel::kernel::KernelContext,
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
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
                generation: carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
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

/// What [`try_run_prepared_cpl0_pool`] returns for carrier `C`.
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub type PreparedCpl0PoolResult<C> = Result<
    PreparedCpl0PoolOutcome<
        <C as carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>::CpuIo,
        <C as carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier>::Memory,
    >,
    PreparedCpl0PoolFailure<
        <C as carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>::CpuIo,
        <C as carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier>::Memory,
    >,
>;

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_cpl0_pool_with_debug<C: carrick_x86_cpl0_host::cpl0_boot::ProductionCpl0Carrier>(
    machine: C,
    root_context: carrick_kernel::kernel::KernelContext,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    max_traps: usize,
    debug_server: Option<PreparedKvmDebugServer>,
    #[cfg(feature = "carrier-pool-test-control")] test_control: Cpl0PoolTestControl<
        <C::CpuIo as carrick_hal::CarrierCpu>::Kick,
    >,
    lane_exit_budgets: Option<(usize, usize)>,
) -> PreparedCpl0PoolResult<C> {
    use crate::vcpu_loop::executor::{self, PersistentTaskBinding};
    let stage2_faults = machine.host_stage2_fault_source();
    // Host IPC releases (exit drains) wake tasks parked in this carrier's
    // zone, which lives in its guest RAM rather than a process-global table.
    root_context
        .kernel()
        .ipc()
        .map_err(|error| RuntimeError::Configuration(format!("x86 IPC authority: {error:?}")))?
        .bind_carrier_zone(machine.custody().carrier_zone_wake()?)
        .map_err(|_| {
            RuntimeError::Configuration("x86 IPC authority already bound a carrier zone".into())
        })?;
    // The container's clock owns the ring realtime word from here on: every
    // offset change (clock_settime, settimeofday, adjtimex) re-publishes it.
    if let Some((host_off, publish)) = machine.custody().ring_realtime_word() {
        root_context
            .task()
            .container()
            .clock()
            .bind_ring_realtime(carrick_kernel::kernel::RingRealtimeWord::new(
                host_off, publish,
            ))
            .map_err(|_| {
                RuntimeError::Configuration("x86 container clock already bound a carrier".into())
            })?;
    }
    let census_scope = dispatcher.container().launch().carrier_scope_id.clone();
    #[cfg(feature = "carrier-pool-test-control")]
    let guest_idle_hooks = test_control.guest_idle_hooks.clone();
    let Cpl0RootPool {
        vcpu_budget,
        physical,
        reporter,
        stats,
        dispatcher,
        scheduler,
        state,
        generation,
        binding,
        directory,
        dormant,
        factory,
        completed: completed_rx,
    } = assemble_cpl0_root_pool(
        machine,
        &root_context,
        dispatcher,
        max_traps,
        lane_exit_budgets,
        #[cfg(feature = "carrier-pool-test-control")]
        test_control,
    )?;
    if let Some((_, ref physical_debug)) = debug_server {
        physical_debug.attach(&physical);
    }
    let _debug_server = debug_server;
    let cpu_count = scheduler.policy().cpu_count();
    let pool_config = executor::ExecutorPoolConfig {
        bound_workers: cpu_count,
        spare_executors: 0,
        vcpu_ceiling: vcpu_budget,
        reserve: 0,
    };
    #[cfg(feature = "carrier-pool-test-control")]
    let pool = executor::ExecutorPool::start_with_guest_idle_hooks(
        pool_config,
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&directory),
        executor::ExecutorBoundaryAudit,
        guest_idle_hooks,
    )
    .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
    #[cfg(not(feature = "carrier-pool-test-control"))]
    let pool = executor::ExecutorPool::start(
        pool_config,
        Arc::clone(&scheduler),
        Arc::clone(&factory),
        Arc::clone(&directory),
        executor::ExecutorBoundaryAudit,
    )
    .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
    // The carrier owns host signal ingress before the guest's first
    // instruction (#3258): a host SIGHUP/SIGINT/QUIT/TERM is the guest's to
    // decide, in ring, never the carrier's default action. The pump kicks
    // this pool's workers; the binding is withdrawn before the pool retires.
    let pump_wake = carrick_hal::signal_pump::bind_pump_wake::<carrick_vmm_kvm::KvmGlue>(
        pool.host_signal_wake(),
    );
    let start_gate = root_context
        .thread()
        .take_opened_start_gate(generation)
        .ok_or_else(|| RuntimeError::Configuration("KVM root start gate absent".into()))?;
    let proof = executor::TaskActivationProof::validate(
        &root_context,
        &state,
        generation,
        binding.load_identity(),
        start_gate,
    )?;
    dormant.activate(&scheduler, Arc::clone(root_context.thread()), proof)?;
    drop(factory);
    crate::el1_census::init_from_env();
    let completion = completed_rx.recv();
    // The terminal owner has completed the root. Publish before pool teardown
    // and before returning its result to the CLI or embedder.
    let census = if crate::el1_census::enabled() {
        physical
            .syscall_counters()
            .map_err(std::io::Error::other)
            .and_then(|counters| {
                let fork_refusals = crate::el1_census::ForkRefusalCensus::from_stock(
                    &physical
                        .fork_stock_counters()
                        .map_err(std::io::Error::other)?,
                    physical
                        .fork_admission_refusal()
                        .map_err(std::io::Error::other)?,
                );
                crate::el1_census::publish_counters_terminal(
                    Some(&census_scope),
                    &counters,
                    carrick_spec::syscall_census::CensusIsa::X86_64,
                    Some(fork_refusals),
                )
            })
    } else {
        Ok(())
    };
    drop(pump_wake);
    let shutdown_report = pool.shutdown();
    #[cfg(feature = "carrier-pool-test-control")]
    let settled_runnable_count = shutdown_report.as_ref().map_or(0, |report| {
        report
            .events()
            .iter()
            .filter(|receipt| {
                matches!(
                    receipt.event,
                    executor::ExecutorPoolEvent::SettledRunnable { .. }
                )
            })
            .count()
    });
    let shutdown = shutdown_report
        .map(|_| ())
        .map_err(|error| error.to_string());
    // #2799 / #2826: `pool.shutdown()` joined every worker on every outcome,
    // so no lane can adopt or cancel an exec again. Drain unadopted rows once
    // before any `?` so `Err` exits never leave sealed rows live.
    let exec_drain = physical.retire_exec_preparations_at_carrier_exit();
    let authority_refusals = stats.authority_refusals().unwrap_or_default();
    let (outcome, teardown_death) = settle_cpl0_pool_completion(
        census,
        completion,
        shutdown,
        scheduler.executor_death(),
        exec_drain,
        authority_refusals,
        &stats,
        Some(Arc::clone(&physical)),
    )?;
    let (guest_entries, portal_exits) = physical.initial_execution_witness()?;
    let physical_crossing_families: Vec<_> = physical
        .physical_crossing_counts()?
        .into_iter()
        .filter(|(_, count)| *count != 0)
        .map(|(family, count)| crate::compat::ExecutionFamilyCount {
            family: family.as_str().to_owned(),
            count,
        })
        .collect();
    // A settlement doorbell rides the owner-grant port: already one exit there.
    let physical_exits: u64 = physical_crossing_families
        .iter()
        .filter(|row| row.family != "return_settlement")
        .map(|row| row.count)
        .sum();
    let count_family = |families: std::collections::BTreeMap<&'static str, u64>| {
        families
            .into_iter()
            .map(|(family, count)| crate::compat::ExecutionFamilyCount {
                family: family.to_owned(),
                count,
            })
            .collect()
    };
    let (forward_families, refusal_families) = stats.snapshot()?;
    let host_forwards = forward_families.values().sum();
    let mut report = reporter.snapshot();
    report.set_ring_refusals(crate::el1_census::ring_refusals(
        &physical.syscall_counters()?,
        carrick_spec::syscall_census::CensusIsa::X86_64,
    ));
    report.execution_witness = Some(crate::compat::ExecutionWitness {
        backend: C::BACKEND_LABEL.to_owned(),
        guest_entries,
        portal_exits: portal_exits + physical_exits,
        host_forwards,
        anonymous_private_pages: physical.anonymous_private_pages()?,
        anonymous_private_mms: physical
            .anonymous_private_mms()?
            .into_iter()
            .map(|row| carrick_observability::compat::AnonymousPrivateMm {
                mm: row.mm,
                root: row.root,
                incarnation: row.incarnation,
                generation: row.generation,
                private_pages: row.private_pages,
                cpu_mask: row.cpu_mask,
            })
            .collect(),
        cross_mm_private_aliases: physical.cross_mm_private_aliases()?,
        peer_active_private_grants: physical.peer_active_private_grants()?,
        shootdown_rendezvous: physical.shootdown_rendezvous()?,
        host_stage2_faults: stage2_faults
            .as_ref()
            .and_then(|source| source.host_stage2_faults()),
        large_page_windows: physical.large_page_windows()?,
        reservation_node_banks: physical.reservation_node_banks()?,
        physical_crossing_families,
        host_forward_families: count_family(forward_families),
        guest_refusal_families: count_family(refusal_families),
        fork_admission_refusal: physical.fork_admission_refusal()?,
        peak_memslots: physical.peak_memslots()?,
        live_memslots: physical.live_memslots()?,
        live_window_slots: physical.live_window_slots()?,
        reclaimed_window_slots: physical.reclaimed_window_slots()?,
        fork_stock_families: physical
            .fork_stock_counters()?
            .families()
            .into_iter()
            .map(|(family, count)| crate::compat::ExecutionFamilyCount {
                family: family.to_owned(),
                count,
            })
            .collect(),
    });
    #[cfg(feature = "carrier-pool-test-control")]
    let published_owned_exit_status = match &outcome {
        crate::vcpu_loop::executor::cpl0::InitialProcessExit::OwnedExit { status, .. } => {
            Some(status.raw())
        }
        _ => None,
    };
    let (exit_code, terminating_signal, traps, fault_record, run_failure) = match outcome {
        crate::vcpu_loop::executor::cpl0::InitialProcessExit::OwnedExit { status, exits } => {
            let signal = status.term_signal().map(i32::from);
            (
                signal.map_or(status.raw() >> 8, |signal| 128 + signal),
                signal,
                exits,
                None,
                None,
            )
        }
        crate::vcpu_loop::executor::cpl0::InitialProcessExit::RunFailed { cause, exits } => {
            (125, None, exits, None, Some(cause))
        }
        crate::vcpu_loop::executor::cpl0::InitialProcessExit::Exited { code, exits } => {
            (code, None, exits, None, None)
        }
        crate::vcpu_loop::executor::cpl0::InitialProcessExit::Fault { record, exits } => {
            if record.cs & 3 != 3 {
                return Err(
                    RuntimeError::Unsupported(format!("CPL0 kernel fault: {record:?}")).into(),
                );
            }
            let (signal, _) = record.linux_signal().ok_or_else(|| {
                RuntimeError::Unsupported(format!("unclassified x86 user fault: {record:?}"))
            })?;
            (128 + signal, Some(signal), exits, Some(record), None)
        }
    };
    let (stdout, mut stderr) = {
        let dispatcher = dispatcher
            .lock()
            .map_err(|_| RuntimeError::Configuration("KVM dispatcher poisoned".into()))?;
        (dispatcher.stdout(), dispatcher.stderr())
    };
    if let Some(cause) = run_failure {
        // The cause names the kernel site that raised it (#2853).
        stderr.extend_from_slice(format!("carrick: run failed: {cause}\n").as_bytes());
    }
    Ok(PreparedCpl0PoolOutcome {
        #[cfg(feature = "carrier-pool-test-control")]
        published_owned_exit_status,
        #[cfg(feature = "carrier-pool-test-control")]
        settled_runnable_count,
        run: RunResult {
            exit_code,
            terminating_signal,
            stdout,
            stderr,
            traps,
            report,
            trap_limit_hit: false,
            terminal_reason: None,
        },
        physical,
        fault_record,
        teardown_death,
    })
}

/// Everything `prepare` resolves before it touches the filesystem: page
/// geometry, the host resolver snapshot, the network lease and
/// the verbatim environment. Owns the [`LaunchContext`].
pub struct ExecutionPlan {
    launch: LaunchContext,
    page: carrick_kernel::page_profile::ExecutionPlan,
    host_resolver: Option<HostResolverSnapshot>,
    network: Arc<RuntimeNetwork>,
    env: Vec<String>,
}

impl ExecutionPlan {
    pub fn launch(&self) -> &LaunchContext {
        &self.launch
    }
}

pub fn resolve_plan(spec: &RunSpec, launch: LaunchContext) -> Result<ExecutionPlan, RuntimeError> {
    let page = carrick_kernel::page_profile::resolve_execution_plan(
        spec,
        crate::hardware_device_present(),
    )?;
    debug_assert_eq!(
        page.page_geometry.linux_page_size,
        carrick_kernel::page_profile::DEFAULT_LINUX_PAGE_SIZE
    );
    let host_resolver = HostResolverSnapshot::capture_for_network(&spec.network.namespace)
        .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
    // Name the host process `carrick: <argv>` up front so it's identifiable in
    // ps/Activity Monitor even before the guest sets its own comm via prctl.
    {
        let cmdline = spec.process.argv.join(" ");
        carrick_kernel::dispatch::set_host_process_name(cmdline.as_bytes());
    }
    let network = Arc::new(
        RuntimeNetwork::create(&spec.network.namespace)
            .map_err(|e| RuntimeError::Unsupported(format!("network setup failed: {e}")))?,
    );
    // The environment is already fully resolved by the engine layer (image
    // ENV + baseline defaults + overrides, docker precedence). Pass it through
    // verbatim: a second baseline here would place duplicate keys BEFORE
    // spec.envp and glibc's getenv returns the first match.
    Ok(ExecutionPlan {
        launch,
        page,
        host_resolver,
        network,
        env: spec.process.envp.clone(),
    })
}

/// Embedder-supplied additions, applied between dispatcher construction and
/// boot. Builder-style; moved into [`Runtime::prepare`], so nothing can be
/// added after preparation.
#[derive(Default)]
pub struct RuntimeExtensions {
    vfs_mounts: Vec<(Utf8PathBuf, Box<dyn Vfs>)>,
    stdio: Option<StdioSink>,
    observers: Vec<Arc<dyn carrick_kernel::observe::SyscallObserver>>,
    interceptors: Vec<Arc<dyn carrick_kernel::observe::SyscallInterceptor>>,
    time: Option<carrick_kernel::kernel::container::TimeControl>,
    scheduler: Option<Arc<dyn carrick_hal::SchedulingPolicy>>,
    host_io: Option<Arc<dyn carrick_kernel::dispatch::HostIo>>,
    budget: Option<Arc<carrick_kernel::observe::ResourceBudget>>,
    network_interposer: Option<carrick_kernel::network::interposer::NetworkInterposer>,
    work_scope: Option<carrick_observability::work_meter::WorkScope>,
}

impl RuntimeExtensions {
    /// Replace the external filesystem durability operations before boot.
    pub fn host_io(mut self, host_io: Arc<dyn carrick_kernel::dispatch::HostIo>) -> Self {
        self.host_io = Some(host_io);
        self
    }
    /// Mount `vfs` at the absolute guest path `target` (longest prefix wins,
    /// shadowing the image and any `RunSpec` bind mount at the same point).
    pub fn vfs_mount(mut self, target: Utf8PathBuf, vfs: Box<dyn Vfs>) -> Self {
        self.vfs_mounts.push((target, vfs));
        self
    }

    /// The caller-owned sink for a `StdioMode::Piped` run. For
    /// `Inherit`/`Captured` the `RunSpec::stdio` mode alone is authoritative
    /// and supplying a sink here is a `RuntimeError::Configuration` (see
    /// `resolve_stdio`) — never a silent override of the spec.
    pub fn stdio(mut self, sink: StdioSink) -> Self {
        self.stdio = Some(sink);
        self
    }

    /// Register a syscall observer to receive lifecycle and syscall events.
    pub fn observer(mut self, observer: Arc<dyn carrick_kernel::observe::SyscallObserver>) -> Self {
        self.observers.push(observer);
        self
    }

    /// Register multiple syscall observers.
    pub fn observers<I>(mut self, observers: I) -> Self
    where
        I: IntoIterator<Item = Arc<dyn carrick_kernel::observe::SyscallObserver>>,
    {
        self.observers.extend(observers);
        self
    }

    /// Register a trusted syscall interceptor for this container.
    ///
    /// Interceptors run in registration order and may rewrite only the six
    /// scalar argument words or propose a terminal return/errno.
    pub fn interceptor(
        mut self,
        interceptor: Arc<dyn carrick_kernel::observe::SyscallInterceptor>,
    ) -> Self {
        self.interceptors.push(interceptor);
        self
    }

    /// Register multiple trusted syscall interceptors in iterator order.
    pub fn interceptors<I>(mut self, interceptors: I) -> Self
    where
        I: IntoIterator<Item = Arc<dyn carrick_kernel::observe::SyscallInterceptor>>,
    {
        self.interceptors.extend(interceptors);
        self
    }

    /// Attach a fault injector to simulate syscall and I/O failures.
    pub fn fault_injector(self, injector: carrick_kernel::observe::FaultInjector) -> Self {
        self.observer(Arc::new(injector))
    }

    /// Time control for the container.
    /// Install the scheduling policy the carrier's run queue will use.
    ///
    /// CARRIER-scoped: one HVPatch carrier has one run queue, so the policy
    /// and the guest CPU count it fixes apply to every container the carrier
    /// runs. Installing after the carrier's scheduler exists, or installing a
    /// second, different policy, is a `RuntimeError::Configuration` — never a
    /// silent no-op.
    pub fn scheduler(mut self, policy: Arc<dyn carrick_hal::SchedulingPolicy>) -> Self {
        self.scheduler = Some(policy);
        self
    }

    pub fn time(mut self, control: carrick_kernel::kernel::container::TimeControl) -> Self {
        self.time = Some(control);
        self
    }

    /// Attach a resource budget quota to the container.
    pub fn resource_budget(mut self, budget: carrick_kernel::observe::ResourceBudget) -> Self {
        self.budget = Some(Arc::new(budget));
        self
    }

    /// Register a network interposer to mock or intercept outbound guest connections.
    pub fn network_interposer(
        mut self,
        interposer: carrick_kernel::network::interposer::NetworkInterposer,
    ) -> Self {
        self.network_interposer = Some(interposer);
        self
    }

    /// Attach an execution-scoped work meter scope to the container.
    pub fn work_scope(mut self, scope: carrick_observability::work_meter::WorkScope) -> Self {
        self.work_scope = Some(scope);
        self
    }
}

/// Reconcile the spec's output mode with the extension sink. The spec is the
/// engine's contract, the sink is the embedder's; they must say the same
/// thing, and a tty run streams by definition.
fn resolve_stdio(spec: &RunSpec, ext: Option<StdioSink>) -> Result<StdioSink, RuntimeError> {
    if spec.process.tty && spec.process.stdio != StdioMode::Inherit {
        return Err(RuntimeError::Configuration(format!(
            "tty runs stream to the carrier's terminal; StdioMode::{:?} is not a tty mode",
            spec.process.stdio
        )));
    }
    match (spec.process.stdio, ext) {
        (StdioMode::Inherit, None) => Ok(StdioSink::Inherit),
        (StdioMode::Captured, None) => Ok(StdioSink::Captured),
        (StdioMode::Piped, Some(sink @ StdioSink::Piped { .. })) => Ok(sink),
        (StdioMode::Piped, _) => Err(RuntimeError::Configuration(
            "StdioMode::Piped requires RuntimeExtensions::stdio(StdioSink::Piped { .. })"
                .to_owned(),
        )),
        (mode, Some(_)) => Err(RuntimeError::Configuration(format!(
            "RuntimeExtensions::stdio conflicts with RunSpec stdio mode {mode:?}"
        ))),
    }
}

enum RootBacking {
    Host,
    #[cfg(feature = "fs-memory")]
    Memory {
        rootfs: carrick_vfs::rootfs::RootFs,
    },
}

/// A fully built container waiting to boot. Single-use: `execute` takes
/// `self`. Field order is drop order — the dispatcher (which owns the fs
/// backend and the network lease) first, then the terminal restore.
pub struct PreparedRun {
    arm_ring_first: carrick_spec::ArmRingFirst,
    backend: ExecutionBackend,
    executable: String,
    argv: Vec<String>,
    env: Vec<String>,
    max_traps: usize,
    debug_state_path: Option<PathBuf>,
    root: RootBacking,
    dispatcher: SyscallDispatcher,
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    kvm_debug: Option<PreparedKvmDebugServer>,
    interactive_session: Option<InteractiveSession>,
    carrier: crate::carrier::CarrierRuntime,
    carrier_lease: crate::carrier::CarrierLease,
}

/// Install the resolved page geometry. The UTS nodename is already frozen in
/// the prepared container and `set_container` binds that exact namespace to
/// the dispatcher; resolving or rewriting it here would duplicate a host
/// probe and create two launch-time authorities.
fn configure_page_geometry(dispatcher: &mut SyscallDispatcher, plan: &ExecutionPlan) {
    dispatcher.set_page_geometry(plan.page.page_geometry);
}

/// Initial cwd, credentials and the launch-time syscall policy, in the order
/// `execute.rs` applied them. The host backend calls
/// `sandbox_exec_to_container` + `set_executable_path` between this and
/// [`configure_page_geometry`], exactly where `execute.rs` did.
fn configure_identity_and_policy(
    dispatcher: &mut SyscallDispatcher,
    spec: &RunSpec,
    container: &carrick_kernel::kernel::Container,
    credentials: (carrick_abi::NsUid, carrick_abi::NsGid),
) {
    if let Some(cwd) = &spec.process.cwd {
        dispatcher.set_cwd(cwd.as_str());
    }
    dispatcher.set_credentials(credentials.0, credentials.1);
    // Launch-time container syscall policy (the Docker default-seccomp model,
    // or unconfined) — before boot, inherited by the whole guest process tree.
    dispatcher.apply_launch_privileges(spec.security.seccomp_policy, container);
}

/// Resolve a retained named identity against the root that will become visible
/// to the initial guest. Numeric specs have already been resolved by the
/// engine, but numeric user/name group mixtures arrive here as `Named`.
fn resolve_initial_identity(
    identity: &InitialIdentity,
    resolved: (carrick_abi::NsUid, carrick_abi::NsGid),
    read_file: impl Fn(&str) -> Result<String, String>,
) -> Result<(carrick_abi::NsUid, carrick_abi::NsGid), RuntimeError> {
    let InitialIdentity::Named(spec) = identity else {
        return Ok(resolved);
    };
    let (user_part, group_part) = match spec.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (spec.as_str(), None),
    };
    if user_part.is_empty() {
        return Err(RuntimeError::Configuration(format!(
            "invalid user spec: {spec:?}"
        )));
    }
    let (uid, default_gid) = match user_part.parse::<u32>() {
        Ok(uid) => (carrick_abi::NsUid::new(uid), None),
        Err(_) => {
            let passwd = read_file("/etc/passwd").map_err(|error| {
                RuntimeError::Configuration(format!(
                    "unknown user: {user_part} (failed to read /etc/passwd: {error})"
                ))
            })?;
            lookup_user_in_passwd(&passwd, user_part)
                .map(|(uid, gid)| (uid, Some(gid)))
                .ok_or_else(|| RuntimeError::Configuration(format!("unknown user: {user_part}")))?
        }
    };
    let gid = match group_part {
        Some(group) => match group.parse::<u32>() {
            Ok(gid) => carrick_abi::NsGid::new(gid),
            Err(_) => {
                let groups = read_file("/etc/group").map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "unknown group: {group} (failed to read /etc/group: {error})"
                    ))
                })?;
                lookup_group_in_group(&groups, group)
                    .ok_or_else(|| RuntimeError::Configuration(format!("unknown group: {group}")))?
            }
        },
        None => default_gid.unwrap_or(carrick_abi::NsGid::ROOT),
    };
    Ok((uid, gid))
}

fn resolve_initial_identity_from_rootfs(
    identity: &InitialIdentity,
    uid: carrick_abi::NsUid,
    gid: carrick_abi::NsGid,
    rootfs: &carrick_vfs::rootfs::RootFs,
) -> Result<(carrick_abi::NsUid, carrick_abi::NsGid), RuntimeError> {
    resolve_initial_identity(identity, (uid, gid), |path| {
        rootfs
            .read_to_string(path)
            .map_err(|error| error.to_string())
    })
}

fn resolve_initial_identity_from_host(
    identity: &InitialIdentity,
    uid: carrick_abi::NsUid,
    gid: carrick_abi::NsGid,
    host: &HostFsBackend,
) -> Result<(carrick_abi::NsUid, carrick_abi::NsGid), RuntimeError> {
    resolve_initial_identity(identity, (uid, gid), |path| {
        let bytes = host
            .file_contents(path)
            .ok_or_else(|| "not found".to_owned())?;
        String::from_utf8(bytes).map_err(|error| error.to_string())
    })
}

fn lookup_user_in_passwd(
    passwd_content: &str,
    username: &str,
) -> Option<(carrick_abi::NsUid, carrick_abi::NsGid)> {
    for line in passwd_content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let uid = fields.next()?;
        let gid = fields.next()?;
        if name == username {
            return Some((
                carrick_abi::NsUid::new(uid.parse().ok()?),
                carrick_abi::NsGid::new(gid.parse().ok()?),
            ));
        }
    }
    None
}

fn lookup_group_in_group(group_content: &str, groupname: &str) -> Option<carrick_abi::NsGid> {
    for line in group_content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let gid = fields.next()?;
        if name == groupname {
            return Some(carrick_abi::NsGid::new(gid.parse().ok()?));
        }
    }
    None
}

fn install_spec_mounts(dispatcher: &mut SyscallDispatcher, spec: &RunSpec) {
    for mount in &spec.mounts.mounts {
        let host_path = PathBuf::from(mount.source.as_std_path());
        let target_path = PathBuf::from(mount.target.as_std_path());
        let bind_vfs = BindVfs::new(mount.target.as_str(), host_path, mount.readonly);
        dispatcher.register_mount(target_path, Box::new(bind_vfs));
    }
    if spec.platform == Platform::Amd64 {
        install_rosetta_mounts(dispatcher);
    }
}

fn layer_paths(spec: &RunSpec) -> Vec<PathBuf> {
    spec.mounts
        .rootfs_layers
        .iter()
        .map(|p| PathBuf::from(p.as_std_path()))
        .collect()
}

/// `--fs host`: stream every OCI layer onto the cap-std scratch Dir. An
/// `exec_overlay` ATTACHES a running container's existing overlay and skips
/// extraction; a managed container gets a STABLE overlay under its registry
/// dir; a foreground run gets an ephemeral per-run TempDir.
fn prepare_host_backend(
    spec: &RunSpec,
    plan: &ExecutionPlan,
    container: &Arc<carrick_kernel::kernel::Container>,
    bind_cache_cohorts: Arc<carrick_vfs::fs_resolve_cache::BindCacheCohorts>,
) -> Result<SyscallDispatcher, RuntimeError> {
    let exec_overlay = container.launch().exec_overlay.as_deref();
    let managed_scratch = match exec_overlay {
        Some(_) => None,
        None => container
            .launch()
            .registry_id()
            .and_then(|id| detached_stable_scratch_path(id).map(|path| (id.to_owned(), path))),
    };
    let mut host = if let Some(scratch) = exec_overlay {
        HostFsBackend::attach(scratch.as_std_path(), std::sync::Arc::default()).map_err(|e| {
            RuntimeError::FsBackend(anyhow::anyhow!(
                "failed to attach container overlay {scratch}: {e}"
            ))
        })?
    } else if let Some((_, scratch)) = &managed_scratch {
        HostFsBackend::attach_or_create(scratch, std::sync::Arc::default()).map_err(|e| {
            RuntimeError::FsBackend(anyhow::anyhow!("failed to create container overlay: {e}"))
        })?
    } else {
        HostFsBackend::new().map_err(|e| {
            RuntimeError::FsBackend(anyhow::anyhow!("failed to create scratch directory: {e}"))
        })?
    };

    // Darwin native runs bind the once-extracted digest-keyed cache directly
    // as an immutable lower and leave this run's host root sparse; the exact
    // `CARRICK_FS_CACHED_LOWER=0` hatch keeps the full-root extraction path.
    let cache_root = carrick_vfs::fs_backend::default_scratch_root().map_err(|error| {
        RuntimeError::FsBackend(anyhow::anyhow!(
            "failed to locate rootfs cache directory: {error}"
        ))
    })?;
    let root_layout = prepare_host_root(
        &mut host,
        &layer_paths(spec),
        exec_overlay.is_some(),
        cached_lower_enabled(&plan.page),
        &cache_root,
    )
    .map_err(|error| {
        RuntimeError::FsBackend(anyhow::anyhow!("failed to prepare OCI rootfs: {error}"))
    })?;
    // Resolve against the image-only root before baseline files and user mounts
    // become visible. An attached exec overlay is mutable by design, so retain
    // the image-only view there rather than allowing it to alter initial USER.
    let credentials = if exec_overlay.is_some()
        && matches!(&spec.process.initial_identity, InitialIdentity::Named(_))
    {
        let image_root =
            carrick_vfs::rootfs::RootFs::from_layer_paths(layer_paths(spec)).map_err(|e| {
                RuntimeError::FsBackend(anyhow::anyhow!(
                    "failed to compose image rootfs to resolve user: {e}"
                ))
            })?;
        resolve_initial_identity_from_rootfs(
            &spec.process.initial_identity,
            spec.process.uid,
            spec.process.gid,
            &image_root,
        )?
    } else {
        match &root_layout {
            HostRootLayout::CachedLower(rootfs) => resolve_initial_identity_from_rootfs(
                &spec.process.initial_identity,
                spec.process.uid,
                spec.process.gid,
                rootfs,
            )?,
            HostRootLayout::Materialized => resolve_initial_identity_from_host(
                &spec.process.initial_identity,
                spec.process.uid,
                spec.process.gid,
                &host,
            )?,
        }
    };

    // The overlay exists and holds a prepared root: NOW it is safe to tell the
    // registry where it is.
    if let Some((id, scratch)) = &managed_scratch {
        record_detached_scratch(id, scratch);
    }

    let mut dispatcher = if plan.page.backend.uses_prepared_launch() {
        SyscallDispatcher::with_prepared_launch(
            Arc::clone(&plan.network),
            plan.host_resolver.as_ref(),
            crate::platform_bridges(),
            Arc::clone(container),
        )?
    } else {
        let mut dispatcher = SyscallDispatcher::with_network_and_host_resolver(
            Arc::clone(&plan.network),
            plan.host_resolver.as_ref(),
            crate::platform_bridges(),
        );
        dispatcher.set_container(Arc::clone(container));
        dispatcher
    };
    if let HostRootLayout::CachedLower(rootfs) = root_layout {
        dispatcher.set_rootfs_layer(rootfs);
    }
    let guest_hostname = container.uts_ns().nodename();
    configure_page_geometry(&mut dispatcher, plan);
    // Sandboxed container fs: forbid the execve host-fs fallback so a target
    // absent from the container ENOENTs instead of escaping to the host.
    dispatcher.sandbox_exec_to_container();
    dispatcher.set_executable_path(spec.process.executable.clone());
    configure_identity_and_policy(&mut dispatcher, spec, container, credentials);

    let hosts_entries = plan
        .network
        .guest_hosts_entries()
        .map_err(|e| RuntimeError::Unsupported(format!("network hosts setup failed: {e}")))?;
    seed_guest_baseline(
        &mut host,
        dispatcher.rootfs(),
        &spec.network.namespace,
        &hosts_entries,
        &spec.network.extra_hosts,
        &guest_hostname,
    );
    dispatcher.set_bind_cache_cohorts(bind_cache_cohorts);
    install_spec_mounts(&mut dispatcher, spec);
    let _ = dispatcher.set_fs_backend(Box::new(host));
    Ok(dispatcher)
}

#[cfg(feature = "fs-memory")]
fn prepare_memory_backend(
    spec: &RunSpec,
    plan: &ExecutionPlan,
    container: &Arc<carrick_kernel::kernel::Container>,
    bind_cache_cohorts: Arc<carrick_vfs::fs_resolve_cache::BindCacheCohorts>,
) -> Result<(SyscallDispatcher, carrick_vfs::rootfs::RootFs), RuntimeError> {
    let rootfs = carrick_vfs::rootfs::RootFs::from_layer_paths(&layer_paths(spec))
        .map_err(|e| RuntimeError::FsBackend(anyhow::anyhow!("failed to compose rootfs: {e}")))?;
    let mut dispatcher = if plan.page.backend.uses_prepared_launch() {
        let mut dispatcher = SyscallDispatcher::with_prepared_launch(
            Arc::clone(&plan.network),
            plan.host_resolver.as_ref(),
            crate::platform_bridges(),
            Arc::clone(container),
        )?;
        dispatcher.set_rootfs_layer(rootfs.clone());
        dispatcher.sandbox_exec_to_container();
        dispatcher.set_executable_path(spec.process.executable.clone());
        dispatcher
    } else {
        let mut dispatcher = SyscallDispatcher::with_rootfs_and_executable_on(
            crate::platform_bridges(),
            rootfs.clone(),
            spec.process.executable.clone(),
        );
        dispatcher.set_container(Arc::clone(container));
        dispatcher
    };
    if let Some(snapshot) = plan.host_resolver.as_ref() {
        dispatcher.set_host_resolver_snapshot(snapshot);
    }
    let guest_hostname = container.uts_ns().nodename();
    let credentials = resolve_initial_identity_from_rootfs(
        &spec.process.initial_identity,
        spec.process.uid,
        spec.process.gid,
        &rootfs,
    )?;
    configure_page_geometry(&mut dispatcher, plan);
    configure_identity_and_policy(&mut dispatcher, spec, container, credentials);
    crate::execute::install_fs_backend(&mut dispatcher, FsBackendKind::Memory, &guest_hostname)
        .map_err(|e| {
            RuntimeError::FsBackend(anyhow::anyhow!("failed to install fs backend: {e}"))
        })?;
    dispatcher.set_bind_cache_cohorts(bind_cache_cohorts);
    install_spec_mounts(&mut dispatcher, spec);
    Ok((dispatcher, rootfs))
}

impl Runtime {
    /// Build the container and stop just short of booting it. On any error
    /// every host mapping, mount, lease and registry publication made so far
    /// is undone (module doc: Rollback).
    pub fn prepare(
        spec: &RunSpec,
        launch: LaunchContext,
        ext: RuntimeExtensions,
    ) -> Result<PreparedRun, RuntimeError> {
        let carrier = crate::carrier::process_carrier()?;
        carrier.initialize_facilities();
        let lease = carrier.reserve(launch)?;
        prepare_on(&carrier, spec, lease, ext)
    }

    /// The CLI seam: prepare with the process-environment launch context and
    /// no extensions, then execute.
    pub fn execute(spec: &RunSpec) -> Result<RunResult, RuntimeError> {
        Self::prepare(
            spec,
            LaunchContext::from_process_env()?,
            RuntimeExtensions::default(),
        )?
        .execute()
    }

    /// Execute through a caller-owned carrier rather than the implicit CLI
    /// compatibility owner.
    pub fn execute_on(
        carrier: &crate::carrier::CarrierRuntime,
        spec: &RunSpec,
        launch: LaunchContext,
    ) -> Result<RunResult, RuntimeError> {
        let lease = carrier.reserve(launch)?;
        prepare_on(carrier, spec, lease, RuntimeExtensions::default())?.execute()
    }
}

/// Prepare one container against the exact carrier generation that admitted
/// its launch. A failed preparation drops `lease`, removing only this
/// container's `Prepared` reservation.
pub fn prepare_on(
    carrier: &crate::carrier::CarrierRuntime,
    spec: &RunSpec,
    lease: crate::carrier::CarrierLease,
    ext: RuntimeExtensions,
) -> Result<PreparedRun, RuntimeError> {
    if !lease.belongs_to(carrier) {
        return Err(RuntimeError::CarrierFailed(
            "prepared lease belongs to a different carrier generation".to_owned(),
        ));
    }
    carrier.initialize_facilities();
    let launch = lease.launch().clone();
    prepare_with_lease(spec, launch, ext, carrier.clone(), lease)
}

fn prepare_with_lease(
    spec: &RunSpec,
    launch: LaunchContext,
    ext: RuntimeExtensions,
    carrier: crate::carrier::CarrierRuntime,
    carrier_lease: crate::carrier::CarrierLease,
) -> Result<PreparedRun, RuntimeError> {
    let RuntimeExtensions {
        vfs_mounts,
        stdio,
        observers,
        interceptors,
        time,
        scheduler,
        host_io,
        budget,
        network_interposer,
        work_scope,
    } = ext;
    if let Some(policy) = scheduler {
        carrier.install_scheduling_policy(policy)?;
    }
    let sink = resolve_stdio(spec, stdio)?;
    #[cfg(target_os = "macos")]
    if spec.platform == Platform::Amd64 {
        rosetta_license_notice();
    }
    let ExecutionPlan {
        launch,
        page,
        host_resolver,
        network,
        env,
    } = resolve_plan(spec, launch)?;
    let network = if let Some(interposer) = network_interposer {
        let net = match Arc::try_unwrap(network) {
            Ok(net) => net.with_interposer(interposer),
            Err(_) => {
                let net = RuntimeNetwork::create(&spec.network.namespace)
                    .map_err(|e| RuntimeError::Unsupported(format!("network setup failed: {e}")))?;
                net.with_interposer(interposer)
            }
        };
        Arc::new(net)
    } else {
        network
    };
    let plan = ExecutionPlan {
        launch,
        page,
        host_resolver,
        network,
        env,
    };

    let guest_hostname = effective_guest_hostname(spec);
    let mut container = carrick_kernel::kernel::Container::new_with_namespaces(
        plan.launch.clone(),
        plan.network.model.clone(),
        guest_hostname.as_ref(),
    )
    .with_launch_capabilities(&spec.security.cap_add);
    if let Some(control) = time {
        container = container.with_time_control(control);
    }
    if let Some(ref b) = budget {
        container = container.with_resource_budget(Arc::clone(b));
    }
    let container = Arc::new(container);

    match spec.process.pid {
        PidMode::Host => {}
        PidMode::Private => container.install_private_pid_ns()?,
    }

    let (mut dispatcher, root) = match spec.mounts.fs_backend {
        FsBackendKind::Host => (
            prepare_host_backend(spec, &plan, &container, carrier.bind_cache_cohorts())?,
            RootBacking::Host,
        ),
        #[cfg(feature = "fs-memory")]
        FsBackendKind::Memory => {
            let (dispatcher, rootfs) =
                prepare_memory_backend(spec, &plan, &container, carrier.bind_cache_cohorts())?;
            (dispatcher, RootBacking::Memory { rootfs })
        }
    };

    // Extensions go in after the image, bind and rosetta mounts so an
    // embedder's mount at the same point shadows them (re-mount replaces).
    if let Some(host_io) = host_io {
        dispatcher.set_host_io(host_io);
    }
    for (target, vfs) in vfs_mounts {
        dispatcher.register_mount(PathBuf::from(target.as_std_path()), vfs);
    }
    for interceptor in interceptors {
        dispatcher.install_interceptor(interceptor);
    }
    if let Some(b) = budget {
        dispatcher.install_observer(b);
    }
    for observer in observers {
        dispatcher.install_observer(observer);
    }
    if let Some(scope) = work_scope {
        dispatcher.set_work_scope(scope);
    }
    dispatcher.set_stdio_sink(sink);
    let interactive_session = if spec.process.tty {
        Some(
            InteractiveSession::start(&mut dispatcher, Arc::clone(container.tty_registry()))
                .map_err(|e| {
                    RuntimeError::FsBackend(anyhow::anyhow!(
                        "failed to create carrier-local interactive PTY: {e}"
                    ))
                })?,
        )
    } else {
        None
    };

    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    let kvm_debug = if plan.page.backend.is_x86_cpl0() {
        install_kvm_debug_server(
            &dispatcher,
            &dispatcher.container().launch().carrier_scope_id,
        )
    } else {
        None
    };

    let ExecutionPlan { env, .. } = plan;
    Ok(PreparedRun {
        arm_ring_first: spec.arm_ring_first,
        backend: plan.page.backend,
        executable: spec.process.executable.clone(),
        argv: spec.process.argv.clone(),
        env,
        max_traps: spec.resources.max_traps,
        debug_state_path: spec
            .resources
            .debug_state_path
            .as_ref()
            .map(|p| PathBuf::from(p.as_std_path())),
        root,
        dispatcher,
        interactive_session,
        carrier,
        carrier_lease,
        #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
        kvm_debug,
    })
}

/// runc/shell exit conventions for a failed entrypoint load: 127 for "not
/// found", 126 for "found but not executable"; a configuration-time refusal
/// passes through unwrapped so it surfaces labeled as what it is.
fn classify_run_outcome(
    run: Result<RunResult, RuntimeError>,
    label: &str,
) -> Result<RunResult, RuntimeError> {
    match run {
        Ok(result) => Ok(result),
        Err(e) if is_entrypoint_not_found(&e) => Ok(entrypoint_not_found_result()),
        Err(e) if is_entrypoint_not_executable(&e) => Ok(entrypoint_not_executable_result()),
        Err(
            e @ RuntimeError::Dispatch(
                carrick_kernel::dispatch::DispatchError::InterceptorPanicked { .. },
            ),
        ) => Err(e),
        Err(e @ RuntimeError::Configuration(_)) => Err(e),
        // The kernel-abort sink carries the ONLY copy of the post-mortem. A
        // `FsBackend(anyhow!)` wrap destroys it and relabels the one answer
        // the caller needs ("kernel aborted: container deadline …") as
        // "filesystem backend error: failed to run ELF from dispatcher: …" --
        // the same mislabelling `Configuration` is passed through for.
        Err(e @ RuntimeError::KernelAborted { .. }) => Err(e),
        // A ring stack overflow is a typed terminal report naming the CPU and
        // its stack (#369); stringifying it would leave callers matching text.
        Err(e @ RuntimeError::Trap(carrick_hal::TrapError::El1StackOverflow(_))) => Err(e),
        Err(e) => Err(RuntimeError::FsBackend(anyhow::anyhow!("{label}: {e}"))),
    }
}

impl PreparedRun {
    /// Boot the container and run it to completion. Consumes the run: a second
    /// execute is a compile error.
    ///
    /// ```compile_fail
    /// # use carrick_runtime::PreparedRun;
    /// fn twice(run: PreparedRun) {
    ///     let _ = run.execute();
    ///     let _ = run.execute(); // error[E0382]: use of moved value: `run`
    /// }
    /// ```
    pub fn execute(self) -> Result<RunResult, RuntimeError> {
        let PreparedRun {
            arm_ring_first,
            backend,
            executable,
            argv,
            env,
            max_traps,
            debug_state_path,
            root,
            dispatcher,
            interactive_session,
            carrier,
            carrier_lease,
            #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
            kvm_debug,
        } = self;
        #[cfg(feature = "platform-macos")]
        debug_assert_eq!(backend, ExecutionBackend::HvfAarch64);
        #[cfg(feature = "platform-macos")]
        let run = match root {
            RootBacking::Host => classify_run_outcome(
                run_elf_from_dispatcher_debug_on(
                    &executable,
                    dispatcher,
                    argv,
                    env,
                    RunElfExecutionOptions {
                        arm_ring_first,
                        max_traps,
                        debug_state_path: debug_state_path.as_ref(),
                        carrier,
                        lease: carrier_lease,
                    },
                ),
                "failed to run ELF from dispatcher",
            ),
            #[cfg(feature = "fs-memory")]
            RootBacking::Memory { rootfs } => classify_run_outcome(
                crate::runtime::run_rootfs_elf_with_hvf_args_and_dispatcher_debug_on(
                    &executable,
                    &rootfs,
                    dispatcher,
                    argv,
                    env,
                    RunElfExecutionOptions {
                        arm_ring_first,
                        max_traps,
                        debug_state_path: debug_state_path.as_ref(),
                        carrier,
                        lease: carrier_lease,
                    },
                ),
                "failed to run rootfs ELF",
            ),
        };
        // Explicit positive predicate, not `not(platform-macos)`: the host-OS
        // and hypervisor-backend axes are distinct, and a negation silently
        // captures every future non-macOS host as well
        // (`.semgrep/typed-domains.yml::no-cfg-not-platform-macos`).
        #[cfg(all(
            target_os = "linux",
            feature = "platform-linux",
            target_arch = "x86_64"
        ))]
        let run = if backend.is_x86_cpl0() {
            classify_run_outcome(
                (|| {
                    let dispatcher = dispatcher;
                    let _ = (
                        &debug_state_path,
                        &root,
                        &carrier,
                        &carrier_lease,
                        &arm_ring_first,
                    );
                    let root_context = dispatcher.capture_one_task_context().map_err(|error| {
                        RuntimeError::Unsupported(format!("capture x86 root identity: {error}"))
                    })?;
                    let crate::execute::InitialEntrypoint {
                        path: _resolved_path,
                        bytes,
                        argv,
                    } = crate::execute::prepare_initial_entrypoint(
                        &dispatcher,
                        &root_context,
                        &executable,
                        argv,
                        &env,
                    )?;
                    let argv: Vec<String> = argv
                        .into_iter()
                        .map(String::from_utf8)
                        .collect::<Result<_, _>>()
                        .map_err(|error| {
                            crate::memory::AddressSpaceError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                error,
                            ))
                        })?;
                    let program = dispatcher
                        .with_kernel_credentials(&root_context, || {
                            carrick_mem::elf::ElfProgram::load(&bytes, 62, &|path| {
                                dispatcher.read_exec_file(path)
                            })
                        })
                        .map_err(|error| match error {
                            carrick_mem::elf::ElfInspectError::Io(error) => {
                                crate::memory::AddressSpaceError::Io(error)
                            }
                            error => crate::memory::AddressSpaceError::Elf(error),
                        })?;
                    let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program).map_err(
                        |error| {
                            crate::memory::AddressSpaceError::Elf(
                                carrick_mem::elf::ElfInspectError::Parse(
                                    goblin::error::Error::Malformed(error.to_string()),
                                ),
                            )
                        },
                    )?;
                    let extent_bytes = carrick_x86_cpl0_host::cpl0_boot::initial_extent_bytes_for(
                        &image, &argv, &env,
                    )?;
                    // This per-VM facade owns only physical inventory/ID
                    // custody. CPL0 retains Linux process and MM semantics.
                    let frame_inventory =
                        Arc::new(carrick_kernel::kernel::FrameInventoryAuthority::new())
                            .physical_projection(Arc::new(
                                carrick_kernel::kernel::ObjectIdRegistry::new(),
                            ));
                    let ipc =
                        carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher);
                    match backend {
                        ExecutionBackend::KvmX86Cpl0 => {
                            let machine =
                                carrick_vmm_kvm::cpl0_boot::Cpl0Carrier::boot_production_with_topology(
                                    frame_inventory,
                                    extent_bytes,
                                    ipc,
                                    carrier.kvm_x86_topology(),
                                )?;
                            run_prepared_x86_cpl0_carrier(
                                machine,
                                &image,
                                &argv,
                                &env,
                                root_context,
                                dispatcher,
                                max_traps,
                                kvm_debug,
                            )
                        }
                        ExecutionBackend::SoftX86Cpl0 => {
                            let machine =
                                carrick_vmm_soft::SoftCarrier::boot_production_with_topology(
                                    frame_inventory,
                                    extent_bytes,
                                    ipc,
                                    carrier.soft_x86_topology(),
                                )?;
                            run_prepared_x86_cpl0_carrier(
                                machine,
                                &image,
                                &argv,
                                &env,
                                root_context,
                                dispatcher,
                                max_traps,
                                kvm_debug,
                            )
                        }
                        ExecutionBackend::HvfAarch64 | ExecutionBackend::SoftAarch64 => {
                            unreachable!("guarded by is_x86_cpl0()")
                        }
                    }
                })(),
                "failed to run x86 image",
            )
        } else {
            Err(RuntimeError::Unsupported(format!(
                "Linux execution backend {backend:?} is not available"
            )))
        };
        #[cfg(all(
            target_os = "linux",
            feature = "platform-linux",
            target_arch = "aarch64"
        ))]
        let run = if backend == ExecutionBackend::SoftAarch64 {
            classify_run_outcome(
                (|| {
                    let _ = (
                        &arm_ring_first,
                        &debug_state_path,
                        &root,
                        &carrier,
                        &carrier_lease,
                    );
                    let root_context = dispatcher.capture_one_task_context().map_err(|error| {
                        RuntimeError::CarrierFailed(format!(
                            "capture aarch64 root identity: {error}"
                        ))
                    })?;
                    let crate::execute::InitialEntrypoint {
                        path: resolved_path,
                        bytes,
                        argv,
                    } = crate::execute::prepare_initial_entrypoint(
                        &dispatcher,
                        &root_context,
                        &executable,
                        argv,
                        &env,
                    )?;
                    drop(root_context);
                    let envp: Vec<Vec<u8>> = env.into_iter().map(String::into_bytes).collect();
                    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
                        elf_bytes: &bytes,
                        executable_path: &resolved_path,
                        argv,
                        envp,
                        rootfs_dir: None,
                        upper_dir: None,
                        workdir: None,
                        el1_elf_override: None,
                        max_syscalls: max_traps,
                        // Unused: boot_soft_root_with_dispatcher keeps the prepared dispatcher's stdio sink.
                        stdio: StdioMode::Captured,
                    };
                    crate::vcpu_loop::executor::carrier::soft_a64::run_prepared_soft_a64_root(
                        dispatcher, &config,
                    )
                })(),
                "failed to run aarch64 image",
            )
        } else {
            Err(RuntimeError::Unsupported(format!(
                "Linux/AArch64 execution backend {backend:?} is not available"
            )))
        };
        #[cfg(any(
            all(target_os = "freebsd", feature = "platform-freebsd"),
            all(target_os = "netbsd", feature = "platform-netbsd")
        ))]
        let run = {
            let _ = (
                arm_ring_first,
                backend,
                executable,
                argv,
                env,
                max_traps,
                debug_state_path,
                root,
                dispatcher,
                carrier,
                carrier_lease,
            );
            Err(RuntimeError::Unsupported(
                "Pending port to hvpatch VM carrier model".to_string(),
            ))
        };
        // The guest is gone: give the carrier its terminal back.
        drop(interactive_session);
        run
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camino::Utf8PathBuf;
    use carrick_spec::{
        BackendCapabilities, ExecBackendRequest, FsBackendKind, NetworkNamespaceSpec, PidMode,
        RunSpec, StdioMode,
    };

    struct ContinueInterceptor;

    impl carrick_kernel::observe::SyscallInterceptor for ContinueInterceptor {
        fn intercept(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::InterceptedSyscall<'_>,
        ) -> carrick_kernel::observe::InterceptAction {
            carrick_kernel::observe::InterceptAction::Continue
        }
    }

    #[test]
    fn runtime_extensions_preserve_interceptor_registration_order() {
        let first: Arc<dyn carrick_kernel::observe::SyscallInterceptor> =
            Arc::new(ContinueInterceptor);
        let second: Arc<dyn carrick_kernel::observe::SyscallInterceptor> =
            Arc::new(ContinueInterceptor);

        let extensions = RuntimeExtensions::default()
            .interceptor(Arc::clone(&first))
            .interceptors([Arc::clone(&second)]);

        assert_eq!(extensions.interceptors.len(), 2);
        assert!(Arc::ptr_eq(&extensions.interceptors[0], &first));
        assert!(Arc::ptr_eq(&extensions.interceptors[1], &second));
    }

    #[test]
    fn run_outcome_preserves_typed_interceptor_panics() {
        let expected = carrick_kernel::kernel::container::ContainerId::allocate();
        let panic = RuntimeError::Dispatch(
            carrick_kernel::dispatch::DispatchError::InterceptorPanicked {
                container_id: expected,
            },
        );

        let error = classify_run_outcome(Err(panic), "test launch")
            .expect_err("interceptor panic must remain an infrastructure error");
        assert!(matches!(
            error,
            RuntimeError::Dispatch(carrick_kernel::dispatch::DispatchError::InterceptorPanicked {
                container_id,
            }) if container_id == expected
        ));
    }

    #[test]
    fn run_outcome_preserves_typed_el1_stack_overflows() {
        let usable = carrick_el1_abi::stack_slot_usable_base(2);
        let report = carrick_el1_abi::El1StackOverflow::classify(
            0x9600_0047,
            usable - 0x10,
            usable - 0x10,
            0,
            Some(carrick_guest_arch::CpuId::new(2)),
        )
        .expect("a guard fault");
        let error = classify_run_outcome(
            Err(RuntimeError::Trap(
                carrick_hal::TrapError::El1StackOverflow(Box::new(report)),
            )),
            "test launch",
        )
        .expect_err("a ring stack overflow fails the run");
        assert!(matches!(
            error,
            RuntimeError::Trap(carrick_hal::TrapError::El1StackOverflow(found)) if *found == report
        ));
    }

    #[test]
    fn named_initial_identity_reads_the_already_prepared_rootfs() {
        let scratch = tempfile::tempdir().expect("scratch");
        let layer = scratch.path().join("identity-layer.tar.gz");
        std::fs::write(
            &layer,
            carrick_test_support::gzip_tar_with_links(
                [
                    (
                        "usr/share/image-passwd",
                        b"broken:x:not-a-uid:not-a-gid::/broken:/bin/false\nalice:x:1001:1001::/home/alice:/bin/sh\n".as_slice(),
                    ),
                    (
                        "usr/share/image-group",
                        b"broken:x:not-a-gid:\ndevelopers:x:1002:alice\n".as_slice(),
                    ),
                ],
                [
                    ("etc/passwd", "/usr/share/image-passwd"),
                    ("etc/group", "/usr/share/image-group"),
                ],
            ),
        )
        .expect("write layer");
        let rootfs =
            carrick_vfs::rootfs::RootFs::from_layer_paths([&layer]).expect("prepared rootfs");

        let credentials = resolve_initial_identity_from_rootfs(
            &carrick_spec::InitialIdentity::Named("alice:developers".to_owned()),
            carrick_abi::NsUid::ROOT,
            carrick_abi::NsGid::ROOT,
            &rootfs,
        )
        .expect("resolve from prepared rootfs");

        assert_eq!(
            credentials,
            (carrick_abi::NsUid::new(1001), carrick_abi::NsGid::new(1002))
        );
        assert_eq!(
            resolve_initial_identity_from_rootfs(
                &carrick_spec::InitialIdentity::Named("1001:developers".to_owned()),
                carrick_abi::NsUid::ROOT,
                carrick_abi::NsGid::ROOT,
                &rootfs,
            )
            .expect("numeric user with named group"),
            (carrick_abi::NsUid::new(1001), carrick_abi::NsGid::new(1002))
        );
        assert_eq!(
            resolve_initial_identity_from_rootfs(
                &carrick_spec::InitialIdentity::Named("alice:2000".to_owned()),
                carrick_abi::NsUid::ROOT,
                carrick_abi::NsGid::ROOT,
                &rootfs,
            )
            .expect("named user with numeric group"),
            (carrick_abi::NsUid::new(1001), carrick_abi::NsGid::new(2000))
        );

        let error = resolve_initial_identity_from_rootfs(
            &carrick_spec::InitialIdentity::Named("missing".to_owned()),
            carrick_abi::NsUid::ROOT,
            carrick_abi::NsGid::ROOT,
            &rootfs,
        )
        .expect_err("missing image-only user must remain a hard error");
        assert!(error.to_string().contains("unknown user: missing"));

        let error = resolve_initial_identity_from_rootfs(
            &carrick_spec::InitialIdentity::Named("alice:missing".to_owned()),
            carrick_abi::NsUid::ROOT,
            carrick_abi::NsGid::ROOT,
            &rootfs,
        )
        .expect_err("missing image-only group must remain a hard error");
        assert!(error.to_string().contains("unknown group: missing"));
    }

    #[test]
    fn named_initial_identity_reads_the_materialized_host_root() {
        let scratch = tempfile::tempdir().expect("scratch");
        let layer = scratch.path().join("identity-layer.tar.gz");
        std::fs::write(
            &layer,
            carrick_test_support::gzip_tar([
                (
                    "etc/passwd",
                    b"alice:x:1001:1001::/home/alice:/bin/sh\n".as_slice(),
                ),
                ("etc/group", b"developers:x:1002:alice\n".as_slice()),
            ]),
        )
        .expect("write layer");
        let mut host = HostFsBackend::new().expect("host root");
        host.extract_layers(&[layer])
            .expect("materialize image root");

        assert_eq!(
            resolve_initial_identity_from_host(
                &InitialIdentity::Named("alice:developers".to_owned()),
                carrick_abi::NsUid::ROOT,
                carrick_abi::NsGid::ROOT,
                &host,
            )
            .expect("resolve from materialized host root"),
            (carrick_abi::NsUid::new(1001), carrick_abi::NsGid::new(1002))
        );
    }

    fn hvpatch_run_spec() -> RunSpec {
        RunSpec {
            arm_ring_first: Default::default(),
            process: carrick_spec::ProcessSpec {
                executable: "/bin/sh".to_string(),
                argv: vec!["/bin/sh".to_string()],
                envp: Vec::new(),
                cwd: Some(Utf8PathBuf::from("/")),
                tty: false,
                stdio: StdioMode::Inherit,
                uid: carrick_abi::NsUid::ROOT,
                gid: carrick_abi::NsGid::ROOT,
                initial_identity: InitialIdentity::Resolved,
                pid: PidMode::Host,
            },
            mounts: carrick_spec::MountSpec {
                rootfs_layers: Vec::new(),
                fs_backend: FsBackendKind::Host,
                mounts: Vec::new(),
            },
            network: carrick_spec::NetworkSpec {
                namespace: NetworkNamespaceSpec::default(),
                extra_hosts: Vec::new(),
                hostname: None,
            },
            resources: carrick_spec::ResourceSpec {
                max_traps: 100,
                debug_state_path: None,
            },
            security: carrick_spec::SecuritySpec {
                seccomp_policy: carrick_spec::SeccompPolicy::ContainerDefault,
                cap_add: Vec::new(),
            },
            platform: BackendCapabilities::current().host_isa,
            exec_backend: ExecBackendRequest::HvPatch,
            vcpu: carrick_spec::VcpuBackendRequest::Auto,
        }
    }

    /// Whether this host has an execution backend for [`hvpatch_run_spec`],
    /// read from the production plan resolver rather than from the target
    /// architecture: Linux arm64, FreeBSD and NetBSD build this crate and have
    /// none yet. The preparation tests below hold on both kinds of host: with
    /// a backend they prepare, and without one `prepare` refuses with
    /// [`RuntimeError::Unsupported`] and must roll back just the same.
    fn host_has_execution_backend() -> bool {
        match carrick_kernel::page_profile::resolve_execution_plan(
            &hvpatch_run_spec(),
            crate::hardware_device_present(),
        ) {
            Ok(_) => true,
            Err(RuntimeError::Unsupported(_)) => false,
            Err(error) => panic!("the plan resolver only refuses an unsupported host: {error}"),
        }
    }

    /// A missing rootfs layer fails preparation in the filesystem backend; a
    /// host without an execution backend is refused before that.
    fn assert_missing_layer_refusal(error: &RuntimeError) {
        if host_has_execution_backend() {
            assert!(matches!(error, RuntimeError::FsBackend(_)), "{error}");
        } else {
            assert!(matches!(error, RuntimeError::Unsupported(_)), "{error}");
        }
    }

    /// The independent carrier gate, `process_carrier` and `vm_lifecycle` are
    /// process-wide, while the parallel partition runs tests on many threads.
    /// Every test that asserts them clean takes this lock first, so one test's
    /// live carrier is never read as another test's leak. Reentrant so a test
    /// can hold it across several guarded sections.
    static PROCESS_CARRIER_TEST_LOCK: parking_lot::ReentrantMutex<()> =
        parking_lot::ReentrantMutex::new(());

    struct ProcessCarrierTestGuard {
        test_name: &'static str,
        _exclusive: parking_lot::ReentrantMutexGuard<'static, ()>,
    }

    impl ProcessCarrierTestGuard {
        fn acquire(test_name: &'static str) -> Self {
            let exclusive = PROCESS_CARRIER_TEST_LOCK.lock();
            assert_eq!(
                crate::carrier::live_container_count(),
                0,
                "{test_name}: preceding test leaked a live container in process_carrier"
            );
            let snapshot = crate::vm_lifecycle::process_snapshot();
            assert_eq!(
                snapshot.active, None,
                "{test_name}: preceding test leaked an active VM in vm_lifecycle"
            );
            assert!(
                snapshot.terminal.is_none(),
                "{test_name}: preceding test left a terminal vm_lifecycle violation: {:?}",
                snapshot.terminal
            );
            drop(
                crate::carrier::CarrierRuntime::new_explicit().unwrap_or_else(|err| {
                    panic!(
                        "{test_name}: preceding test leaked an active carrier in independent_carrier_gate: {err}"
                    )
                }),
            );
            Self {
                test_name,
                _exclusive: exclusive,
            }
        }
    }

    impl Drop for ProcessCarrierTestGuard {
        fn drop(&mut self) {
            if std::thread::panicking() {
                let _ = crate::carrier::shutdown();
                crate::carrier::reset_after_fork_child();
                return;
            }
            crate::carrier::shutdown().unwrap_or_else(|err| {
                panic!("{}: process_carrier shutdown failed: {err}", self.test_name)
            });
            let snapshot = crate::vm_lifecycle::process_snapshot();
            assert_eq!(
                snapshot.active, None,
                "{}: VM remained active in vm_lifecycle after shutdown",
                self.test_name
            );
            assert!(
                snapshot.terminal.is_none(),
                "{}: vm_lifecycle recorded a terminal violation: {:?}",
                self.test_name,
                snapshot.terminal
            );
            drop(
                crate::carrier::CarrierRuntime::new_explicit().unwrap_or_else(|err| {
                    panic!(
                        "{}: carrier remained active in independent_carrier_gate after shutdown: {err}",
                        self.test_name
                    )
                }),
            );
        }
    }

    fn test_launch() -> LaunchContext {
        LaunchContext::from_process_env().expect("a foreground launch context needs no env")
    }

    /// Type-level phase order: extensions are MOVED into `prepare` (nothing can
    /// be added afterwards) and `execute` CONSUMES the run (no second execute).
    #[test]
    fn prepared_run_is_single_use_and_extensions_seal_at_prepare() {
        fn extensions_are_moved(ext: RuntimeExtensions) -> RuntimeExtensions {
            ext.stdio(StdioSink::Captured)
        }
        fn execute_consumes(run: PreparedRun) -> Result<RunResult, RuntimeError> {
            run.execute()
        }
        fn assert_send<T: Send>() {}
        assert_send::<PreparedRun>();
        assert_send::<RuntimeExtensions>();
        let _ = extensions_are_moved as fn(RuntimeExtensions) -> RuntimeExtensions;
        let _ = execute_consumes as fn(PreparedRun) -> Result<RunResult, RuntimeError>;
    }

    #[test]
    fn stdio_mode_and_extension_must_agree() {
        let mut spec = hvpatch_run_spec();
        spec.process.stdio = StdioMode::Captured;
        assert!(matches!(
            resolve_stdio(&spec, None),
            Ok(StdioSink::Captured)
        ));
        spec.process.stdio = StdioMode::Inherit;
        assert!(matches!(resolve_stdio(&spec, None), Ok(StdioSink::Inherit)));
        // An extension sink on a non-Piped spec is a contradiction, not a silent override.
        assert!(matches!(
            resolve_stdio(&spec, Some(StdioSink::Captured)),
            Err(RuntimeError::Configuration(_))
        ));
        spec.process.stdio = StdioMode::Piped;
        assert!(matches!(
            resolve_stdio(&spec, None),
            Err(RuntimeError::Configuration(_))
        ));
        assert!(matches!(
            resolve_stdio(&spec, Some(StdioSink::Captured)),
            Err(RuntimeError::Configuration(_))
        ));
        assert!(matches!(
            resolve_stdio(
                &spec,
                Some(StdioSink::Piped {
                    stdout: carrick_kernel::dispatch::PipedOutput::memory(
                        Box::new(std::io::sink())
                    ),
                    stderr: carrick_kernel::dispatch::PipedOutput::memory(
                        Box::new(std::io::sink())
                    ),
                })
            ),
            Ok(StdioSink::Piped { .. })
        ));
        spec.process.tty = true;
        spec.process.stdio = StdioMode::Captured;
        assert!(matches!(
            resolve_stdio(&spec, None),
            Err(RuntimeError::Configuration(_))
        ));
    }

    #[test]
    fn prepare_failure_releases_pid_placement() {
        let _carrier_guard =
            ProcessCarrierTestGuard::acquire("prepare_failure_releases_pid_placement");
        let mut spec = hvpatch_run_spec();
        spec.process.pid = PidMode::Private;
        spec.mounts.rootfs_layers = vec![Utf8PathBuf::from(
            "/nonexistent/carrick-prepare-test/sha256-missing-layer",
        )];
        let err = Runtime::prepare(&spec, test_launch(), RuntimeExtensions::default())
            .err()
            .expect("a missing layer must fail preparation");
        assert_missing_layer_refusal(&err);
    }

    #[test]
    fn prepare_on_holds_and_rolls_back_the_exact_carrier_lease() {
        let _carrier_guard = ProcessCarrierTestGuard::acquire(
            "prepare_on_holds_and_rolls_back_the_exact_carrier_lease",
        );
        let carrier = crate::carrier::CarrierRuntime::new_explicit().expect("explicit carrier");
        let launch = test_launch();
        let lease = carrier.reserve(launch.clone()).expect("reserve");
        let prepared = prepare_on(
            &carrier,
            &hvpatch_run_spec(),
            lease,
            RuntimeExtensions::default(),
        );
        if host_has_execution_backend() {
            let prepared = prepared.expect("empty rootfs prepares");
            assert_eq!(
                carrier.snapshot().expect("snapshot").registered_containers,
                1
            );
            assert_eq!(carrier.snapshot().expect("snapshot").live_containers, 0);
            drop(prepared);
        } else {
            let error = prepared
                .err()
                .expect("a host without an execution backend refuses preparation");
            assert!(matches!(error, RuntimeError::Unsupported(_)), "{error}");
        }
        assert_eq!(
            carrier.snapshot().expect("snapshot").registered_containers,
            0
        );

        let mut missing = hvpatch_run_spec();
        missing.mounts.rootfs_layers = vec![Utf8PathBuf::from(
            "/nonexistent/carrick-prepare-on-test/sha256-missing-layer",
        )];
        let lease = carrier
            .reserve(test_launch())
            .expect("reserve failure case");
        let error = prepare_on(&carrier, &missing, lease, RuntimeExtensions::default())
            .err()
            .expect("missing layer must fail");
        assert_missing_layer_refusal(&error);
        assert_eq!(
            carrier.snapshot().expect("snapshot").registered_containers,
            0
        );
        carrier
            .shutdown_wait()
            .expect("shutdown explicit carrier after prepare_on checks");
    }

    #[test]
    fn process_carrier_test_guard_isolates_leaked_and_concurrent_prepare_leases() {
        // Held across the deliberate unguarded leak below, so no parallel
        // guarded test observes it.
        let _exclusive = PROCESS_CARRIER_TEST_LOCK.lock();
        prepare_failure_releases_pid_placement();
        prepare_on_holds_and_rolls_back_the_exact_carrier_lease();

        let unwound = std::panic::catch_unwind(|| {
            let _carrier_guard = ProcessCarrierTestGuard::acquire("simulated_unwound_prepare_test");
            let _carrier = crate::carrier::process_carrier().expect("process carrier");
            panic!("simulated test failure while process carrier is active");
        });
        assert!(unwound.is_err());

        prepare_on_holds_and_rolls_back_the_exact_carrier_lease();

        let _leaked = crate::carrier::process_carrier().expect("ungated process carrier");
        let detected = std::panic::catch_unwind(|| {
            let _carrier_guard = ProcessCarrierTestGuard::acquire("detects_unguarded_leak");
        });
        assert!(
            detected.is_err(),
            "ProcessCarrierTestGuard::acquire must fail loudly when a prior test leaked process_carrier()"
        );
        drop(_leaked);
        crate::carrier::shutdown().expect("clean up deliberate unguarded leak");
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn execute_releases_pid_placement_after_the_run() {
        let _carrier_guard =
            ProcessCarrierTestGuard::acquire("execute_releases_pid_placement_after_the_run");
        let mut spec = hvpatch_run_spec();
        spec.process.pid = PidMode::Private;
        let result = Runtime::prepare(&spec, test_launch(), RuntimeExtensions::default())
            .expect("empty rootfs prepares")
            .execute()
            .expect("a missing entrypoint classifies as 127");
        assert_eq!(result.exit_code, 127);
    }

    /// Moved from `execute.rs`: the wrapper keeps the 127 classification.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn hvpatch_uses_container_entrypoint_resolution() {
        let _carrier_guard =
            ProcessCarrierTestGuard::acquire("hvpatch_uses_container_entrypoint_resolution");
        let result = Runtime::execute(&hvpatch_run_spec())
            .expect("hvpatch container setup should classify a missing entrypoint");
        assert_eq!(result.exit_code, 127);
        assert!(result.stdout.is_empty());
        assert!(result.stderr.is_empty());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn hvpatch_uses_container_entrypoint_resolution_for_every_container_in_one_carrier() {
        let _carrier_guard = ProcessCarrierTestGuard::acquire(
            "hvpatch_uses_container_entrypoint_resolution_for_every_container_in_one_carrier",
        );
        for round in 0..2 {
            let result = Runtime::execute(&hvpatch_run_spec())
                .expect("hvpatch container setup should classify a missing entrypoint");
            assert_eq!(result.exit_code, 127, "round {round}");
            assert!(result.stdout.is_empty());
            assert!(result.stderr.is_empty());
            assert_eq!(
                crate::carrier::live_container_count(),
                0,
                "round {round}: container must be retired at run end"
            );
        }
        crate::carrier::shutdown().expect("carrier shutdown without a VM is a no-op");
        assert!(crate::vm_lifecycle::process_snapshot().terminal.is_none());
    }

    #[cfg(all(
        target_os = "linux",
        feature = "platform-linux",
        target_arch = "aarch64"
    ))]
    #[test]
    fn soft_a64_execute_on_retires_carrier_across_success_and_boot_failure() {
        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _carrier_guard = ProcessCarrierTestGuard::acquire(
            "soft_a64_execute_on_retires_carrier_across_success_and_boot_failure",
        );

        // Minimal static AArch64 ELF: asserts getpid() == 1 (private PID ns
        // via `with_prepared_launch`, exiting 91 otherwise), writes "ok\n"
        // (3 bytes) to fd 1, and calls exit_group(42). Built in-memory with a
        // configurable load address so we can produce both a valid image and
        // one whose PT_LOAD overlaps the EL1 region (triggering a boot failure
        // after CarrierLease + HostFsBackend + SoftCarrierLease acquisition).
        let build_elf = |code_va: u64| -> Vec<u8> {
            const DATA_OFFSET: usize = 0x800;
            // Assembled with aarch64-linux-gnu-as: adr x1, .+0x7e8 at +0x18 -> +0x800.
            let code: [u32; 15] = [
                0xd280_1588, // mov x8, #172 (getpid)
                0xd400_0001, // svc #0
                0xf100_041f, // cmp x0, #1
                0x5400_0101, // b.ne +0x20 (fail)
                0xd280_0808, // mov x8, #64 (write)
                0xd280_0020, // mov x0, #1
                0x1000_3f41, // adr x1, .+0x7e8
                0xd280_0062, // mov x2, #3
                0xd400_0001, // svc #0
                0xd280_0540, // mov x0, #42
                0x1400_0002, // b +0x8 (exit)
                0xd280_0b60, // fail: mov x0, #91
                0xd280_0bc8, // exit: mov x8, #94 (exit_group)
                0xd400_0001, // svc #0
                0xd420_0000, // brk #0
            ];
            let mut elf = vec![0u8; 0x2000];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2; // ELFCLASS64
            elf[5] = 1; // ELFDATA2LSB
            elf[6] = 1; // EV_CURRENT
            elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[24..32].copy_from_slice(&code_va.to_le_bytes());
            elf[32..40].copy_from_slice(&64u64.to_le_bytes());
            elf[52..54].copy_from_slice(&64u16.to_le_bytes());
            elf[54..56].copy_from_slice(&56u16.to_le_bytes());
            elf[56..58].copy_from_slice(&1u16.to_le_bytes());
            let phdr = 64;
            elf[phdr..phdr + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            elf[phdr + 4..phdr + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
            elf[phdr + 8..phdr + 16].copy_from_slice(&0x1000u64.to_le_bytes());
            elf[phdr + 16..phdr + 24].copy_from_slice(&code_va.to_le_bytes());
            elf[phdr + 24..phdr + 32].copy_from_slice(&code_va.to_le_bytes());
            elf[phdr + 32..phdr + 40].copy_from_slice(&0x1000u64.to_le_bytes());
            elf[phdr + 40..phdr + 48].copy_from_slice(&0x1000u64.to_le_bytes());
            elf[phdr + 48..phdr + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            for (index, word) in code.iter().enumerate() {
                let at = 0x1000 + index * 4;
                elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
            let data_at = 0x1000 + DATA_OFFSET;
            elf[data_at..data_at + 3].copy_from_slice(b"ok\n");
            elf
        };

        let valid_elf = build_elf(0x0040_0000);
        let overlap_elf = build_elf(carrick_el1_abi::EL1_REGION_BASE);
        let scratch = tempfile::tempdir().expect("scratch");
        let layer = scratch.path().join("soft-a64-layer.tar.gz");
        std::fs::write(
            &layer,
            carrick_test_support::gzip_tar_with_modes([
                ("ok", valid_elf.as_slice(), 0o755),
                ("overlap", overlap_elf.as_slice(), 0o755),
                ("not-an-elf", b"not an elf\n".as_slice(), 0o755),
            ]),
        )
        .expect("write OCI layer");

        let spec_for = |executable: &str, vcpu: carrick_spec::VcpuBackendRequest| -> RunSpec {
            let mut spec = hvpatch_run_spec();
            spec.platform = Platform::Aarch64;
            spec.vcpu = vcpu;
            spec.process.pid = PidMode::Private;
            spec.process.stdio = StdioMode::Captured;
            spec.process.executable = executable.to_owned();
            spec.process.argv = vec![executable.to_owned()];
            spec.resources.max_traps = carrick_kernel::run_state::DEFAULT_MAX_TRAPS;
            spec.mounts.rootfs_layers = vec![Utf8PathBuf::from_path_buf(layer.clone()).unwrap()];
            spec
        };

        let carrier = crate::carrier::CarrierRuntime::new_explicit().expect("explicit carrier");

        // 1. Valid soft A64 run succeeds and retires carrier custody.
        let first = Runtime::execute_on(
            &carrier,
            &spec_for("/ok", carrick_spec::VcpuBackendRequest::Soft),
            test_launch(),
        )
        .expect("valid soft A64 run must succeed");
        assert_eq!(first.exit_code, 42);
        assert_eq!(first.terminating_signal, None);
        assert_eq!(first.stdout, b"ok\n");
        assert_eq!(
            first
                .report
                .execution_witness
                .as_ref()
                .map(|w| w.backend.as_str()),
            Some("soft-a64")
        );
        let snap = carrier.snapshot().expect("snapshot after first run");
        assert_eq!(snap.registered_containers, 0);
        assert_eq!(snap.live_containers, 0);

        #[cfg(feature = "fs-memory")]
        {
            let mut spec = spec_for("/ok", carrick_spec::VcpuBackendRequest::Soft);
            spec.mounts.fs_backend = FsBackendKind::Memory;
            let memory = Runtime::execute_on(&carrier, &spec, test_launch())
                .expect("memory-backed soft A64 run must succeed");
            assert_eq!(
                (memory.exit_code, memory.stdout.as_slice()),
                (42, b"ok\n".as_slice()),
                "memory-backed soft A64 root must run as PID 1 (guest exit 91 otherwise)"
            );
        }

        // 2. Malformed ELF classifies as 126 and releases carrier custody.
        let bad_elf = Runtime::execute_on(
            &carrier,
            &spec_for("/not-an-elf", carrick_spec::VcpuBackendRequest::Soft),
            test_launch(),
        )
        .expect("malformed ELF must classify as 126");
        assert_eq!(bad_elf.exit_code, 126);
        assert_eq!(
            carrier
                .snapshot()
                .expect("snapshot after 126")
                .registered_containers,
            0
        );

        // 3. Missing entrypoint classifies as 127 and releases carrier custody.
        let missing = Runtime::execute_on(
            &carrier,
            &spec_for("/missing", carrick_spec::VcpuBackendRequest::Soft),
            test_launch(),
        )
        .expect("missing entrypoint must classify as 127");
        assert_eq!(missing.exit_code, 127);
        assert_eq!(
            carrier
                .snapshot()
                .expect("snapshot after 127")
                .registered_containers,
            0
        );

        // 4. Genuine boot failure (PT_LOAD overlaps EL1 region) returns Err and
        // releases both CarrierLease and SoftCarrierLease.
        let boot_err = Runtime::execute_on(
            &carrier,
            &spec_for("/overlap", carrick_spec::VcpuBackendRequest::Soft),
            test_launch(),
        )
        .expect_err("EL1-overlapping ELF must fail boot");
        assert!(
            matches!(boot_err, RuntimeError::FsBackend(_)),
            "unexpected boot failure variant: {boot_err}"
        );
        let snap = carrier.snapshot().expect("snapshot after boot failure");
        assert_eq!(snap.registered_containers, 0);
        assert_eq!(snap.live_containers, 0);

        // 5. Subsequent valid run on the SAME CarrierRuntime succeeds (proving
        // SoftCarrierLease, EL1 aperture, IPC window and CarrierRuntime retired).
        let second = Runtime::execute_on(
            &carrier,
            &spec_for("/ok", carrick_spec::VcpuBackendRequest::Soft),
            test_launch(),
        )
        .expect("second valid run after boot failure must succeed");
        assert_eq!(second.exit_code, 42);
        assert_eq!(second.stdout, b"ok\n");

        carrier
            .shutdown_wait()
            .expect("explicit carrier shutdown must succeed after soft A64 runs");
    }

    /// #4206 C10. Keep the root dormant so the second physical CPU has
    /// no work. Ring the APIC after the real sti/hlt has parked, with no
    /// pending vector or carrier cancellation. The resulting Halt yields
    /// the taskless seat to the host wait.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    #[test]
    fn soft_peer_halt_returns_to_the_host_wait() {
        use crate::vcpu_loop::executor::{
            GuestIdleExit, PersistentExecutor, PersistentExecutorFactory, ReceiptLog, WorkerKick,
        };
        use carrick_x86_cpl0_host::cpl0_boot::initial_extent_bytes_for;

        const CHILD: &str = "CARRICK_PEER_HALT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let current = std::thread::current();
            let out = carrick_test_support::report_watch::bounded_self_test_command(
                45,
                current.name().expect("named libtest thread"),
            )
            .unwrap()
            .env(CHILD, "1")
            .env("CARRICK_EXPOSED_CPUS", "2")
            .env(
                "CARRICK_RUN_ID",
                format!("peer-halt-{}", std::process::id()),
            )
            .output()
            .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "peer halt: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
        let root = dispatcher.capture_one_task_context().unwrap();
        let elf = crate::runtime::exec::static_x86_successor();
        let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).unwrap();
        let image = carrick_mem::x86_initial_image::prepare_x86_elf(&program).unwrap();
        let mut machine = carrick_vmm_soft::SoftCarrier::boot_production_with_topology(
            root.kernel().physical_frame_inventory(),
            initial_extent_bytes_for(&image, &[], &[]).unwrap(),
            carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher),
            &carrick_hal::carrier::carrier_topology(&carrick_vmm_soft::carrier::SoftX86Carrier),
        )
        .unwrap();
        load_prepared_cpl0_root(&mut machine, &image, &[], &[], &root, &dispatcher).unwrap();
        let apic = machine
            .machine()
            .context()
            .lapic()
            .cluster()
            .expect("production APIC cluster")
            .node(1)
            .expect("CPU 1's APIC");
        let pool = assemble_cpl0_root_pool(
            machine,
            &root,
            dispatcher,
            16,
            None,
            #[cfg(feature = "carrier-pool-test-control")]
            Cpl0PoolTestControl::default(),
        )
        .unwrap();
        let kick = Arc::new(WorkerKick::new(Arc::new(ReceiptLog::default())));
        let registration = pool
            .scheduler
            .register_executor_bound(kick, Some(carrick_hal::GuestCpuId::new(1)), false)
            .unwrap();
        let mut peer = pool.factory.create(&registration).unwrap();
        assert!(peer.has_physical_idle_lane());
        peer.arm_guest_idle().unwrap();
        let wake = std::thread::spawn(move || {
            // The park publishes enrolment under the APIC wait lock.
            // A carrier kick here would consume the HLT as a cancellation.
            assert!(apic.wait_until_parked(std::time::Duration::from_secs(5)));
            apic.kick();
        });
        let result = peer.wait_in_guest();
        wake.join().unwrap();
        let verdict = result.expect("dispatch the idle peer's halt");
        assert!(
            matches!(verdict, GuestIdleExit::Unsupported),
            "HLT must yield to the host wait"
        );
        peer.disarm_guest_idle();
        drop(peer);
        pool.scheduler.unregister_executor(&registration).unwrap();
    }

    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    #[test]
    fn settle_kvm_pool_completion_preserves_original_error_and_reports_drain_error_on_success() {
        use crate::vcpu_loop::executor::cpl0::InitialProcessExit;
        use carrick_hal::TrapError;
        let settle = super::settle_cpl0_pool_completion::<
            carrick_vmm_kvm::carrier_cpu::KvmCpuIo,
            carrick_vmm_kvm::KvmVm,
        >;

        let stats = crate::vcpu_loop::executor::carrier::forward::ForwardStats::default();
        let exited = || Ok(Ok(InitialProcessExit::Exited { code: 0, exits: 1 }));

        // Success path reports drain failure as before.
        let err = settle(
            Ok(()),
            exited(),
            Ok(()),
            None,
            Err(TrapError::Hypervisor("drain boom".into())),
            Vec::new(),
            &stats,
            None,
        )
        .unwrap_err();
        assert!(err.error.to_string().contains("drain boom"), "{err:?}");

        // Each of the 4 Err exits keeps its original error even when drain fails too.
        let census_err = settle(
            Err(std::io::Error::other("census broken")),
            exited(),
            Ok(()),
            None,
            Err(TrapError::Hypervisor("drain boom".into())),
            Vec::new(),
            &stats,
            None,
        )
        .unwrap_err();
        let census_msg = census_err.error.to_string();
        assert!(
            census_msg.contains("publish terminal census: census broken")
                && census_msg.contains("carrier-exit exec drain:")
                && census_msg.contains("drain boom"),
            "{census_msg}"
        );

        let recv_err = settle(
            Ok(()),
            Err(std::sync::mpsc::RecvError),
            Ok(()),
            None,
            Err(TrapError::Hypervisor("drain boom".into())),
            Vec::new(),
            &stats,
            None,
        )
        .unwrap_err();
        let recv_msg = recv_err.error.to_string();
        assert!(
            recv_msg.contains("KVM executor completion:")
                && recv_msg.contains("carrier-exit exec drain:")
                && recv_msg.contains("drain boom"),
            "{recv_msg}"
        );

        let run_err = settle(
            Ok(()),
            Ok(Err("worker died".into())),
            Ok(()),
            None,
            Err(TrapError::Hypervisor("drain boom".into())),
            Vec::new(),
            &stats,
            None,
        )
        .unwrap_err();
        let run_msg = run_err.error.to_string();
        assert!(
            run_msg.contains("worker died")
                && run_msg.contains("carrier-exit exec drain:")
                && run_msg.contains("drain boom"),
            "{run_msg}"
        );

        let shutdown_err = settle(
            Ok(()),
            exited(),
            Err("join failed".into()),
            None,
            Err(TrapError::Hypervisor("drain boom".into())),
            Vec::new(),
            &stats,
            None,
        )
        .unwrap_err();
        let shutdown_msg = shutdown_err.error.to_string();
        assert!(
            shutdown_msg.contains("join failed")
                && shutdown_msg.contains("carrier-exit exec drain:")
                && shutdown_msg.contains("drain boom"),
            "{shutdown_msg}"
        );
    }
}
