#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! Persistent executor backend abstractions and HVPatch hardware executor implementation.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use parking_lot::Mutex;

use carrick_hal::ThreadedEngine;

use carrick_fatal::carrick_fatal;

#[path = "residency.rs"]
pub mod residency;
use super::binding::HvpatchQuantumControl;
use crate::trap::TrapError;
use crate::vcpu_loop::executor::binding::{ExecutorSubmissionContext, PersistentTaskBinding};
use crate::vcpu_loop::executor::settlement::{
    ExecutorCpuReceipt, ExecutorExit, ExecutorSaveError, RunnableTask, SavedRunnable,
};
use carrick_aarch64::persistent::{Aarch64ExecutorFactory, Aarch64PersistentCarrier};
use carrick_aarch64::task_only::Aarch64TaskOnlyEngineState;
use carrick_aarch64::{Aarch64EngineCore, Aarch64TaskEngineState};
use carrick_kernel::kernel::objects::MigratableTaskState;
use carrick_kernel::kernel::objects::{
    ExecutionFailure, ExecutionGeneration, ExecutorId, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{Scheduler, SchedulerError};
pub use residency::{ResidencyGeneration, TaskCpuResidency};

/// Passive native terminal witness: never writes registers or supplies a CPU image.
#[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
pub mod native_terminal_test_control {
    use super::*;

    static ARMED: Mutex<Option<Arc<Mutex<Observation>>>> = Mutex::new(None);

    #[derive(Clone, Debug, Default)]
    pub struct Observation {
        pub thread: Option<ThreadKey>,
        pub hardware_roots: Option<[u64; 2]>,
        pub process_root: Option<u64>,
        pub reloaded_roots: Option<[u64; 2]>,
        pub samples: Vec<(ThreadKey, u64, [u64; 2])>,
    }

    pub struct Guard(Arc<Mutex<Observation>>);

    pub fn arm() -> Guard {
        let observation = Arc::new(Mutex::new(Observation::default()));
        assert!(ARMED.lock().replace(observation.clone()).is_none());
        Guard(observation)
    }

    impl Guard {
        pub fn observation(&self) -> Observation {
            self.0.lock().clone()
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            ARMED.lock().take();
        }
    }

    pub(crate) fn terminal(thread: ThreadKey) {
        if let Some(probe) = ARMED.lock().as_ref() {
            probe.lock().thread.get_or_insert(thread);
        }
    }

    pub(super) fn saved<V: Aarch64PersistentCarrier>(
        thread: ThreadKey,
        binding: &crate::vcpu_loop::continuation::HvpatchTaskBinding,
        engine: &mut Aarch64EngineCore<V>,
    ) -> Result<(), TrapError> {
        let Some(probe) = ARMED.lock().clone() else {
            return Ok(());
        };
        use carrick_aarch64::Aarch64Vcpu;
        let vcpu = engine.vcpu();
        let roots = [
            vcpu.get_sys_reg(carrick_hal::SysReg::Ttbr0)?,
            vcpu.get_sys_reg(carrick_hal::SysReg::Ttbr1)?,
        ];
        let mut observation = probe.lock();
        observation
            .samples
            .push((thread, binding.stage1_ttbr0().unwrap_or(0), roots));
        if observation.thread == Some(thread) && observation.hardware_roots.is_none() {
            observation.hardware_roots = Some(roots);
            observation.process_root = binding.stage1_ttbr0();
        }
        Ok(())
    }

    pub(super) fn loaded(thread: ThreadKey, cpu: &carrick_hal::threaded::GuestCpuState) {
        let Some(probe) = ARMED.lock().clone() else {
            return;
        };
        let mut observation = probe.lock();
        if observation.thread == Some(thread)
            && let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = cpu
        {
            observation.reloaded_roots = Some([cpu.ttbr0, cpu.ttbr1]);
        }
    }
}

/// Signed witnesses observe the real save, with no substitute executor or MM.
#[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
pub mod terminal_save_test_control {
    use super::*;
    use carrick_aarch64::Aarch64Vcpu;
    use carrick_hal::SysReg;

    static ARMED: Mutex<Option<Arc<Probe>>> = Mutex::new(None);

    #[derive(Clone, Debug, Default)]
    pub struct Observation {
        pub roots_before_publication: Option<[u64; 2]>,
        pub maintenance_root: u64,
        pub process_root: u64,
        pub cleanup_failed: bool,
        pub backend_unpublished: bool,
        pub backend_retained: bool,
        pub worker_retained: bool,
    }

    pub(crate) struct Probe {
        fail_second_write: bool,
        observation: Mutex<Observation>,
    }

    impl Probe {
        /// Caller holds the signed suite's guest lock through guard destruction.
        fn arm(fail_second_write: bool) -> Guard {
            let probe = Arc::new(Self {
                fail_second_write,
                observation: Mutex::new(Observation::default()),
            });
            *ARMED.lock() = Some(probe.clone());
            Guard(probe)
        }

        fn observation(&self) -> Observation {
            self.observation.lock().clone()
        }

        pub(crate) fn take() -> Option<Arc<Self>> {
            ARMED.lock().take()
        }

        pub(crate) fn prepare<V: Aarch64PersistentCarrier>(
            &self,
            lifecycle: &V,
            vcpu: &mut V::Vcpu,
            binding: &crate::vcpu_loop::continuation::HvpatchTaskBinding,
        ) -> Result<(), TrapError> {
            let process_root = binding.stage1_ttbr0().ok_or_else(|| {
                TrapError::Hypervisor("terminal save probe lacks process root".into())
            })?;
            let maintenance_root = V::carrier_maintenance_ttbr(lifecycle)?;
            // EL1 may already have vacated them. Install the still-owned task
            // root so omitting either production cleanup write is observable.
            vcpu.set_sys_reg(SysReg::Ttbr0, process_root)?;
            vcpu.set_sys_reg(SysReg::Ttbr1, process_root)?;
            let mut observation = self.observation.lock();
            observation.process_root = process_root;
            observation.maintenance_root = maintenance_root;
            if self.fail_second_write {
                V::fail_terminal_save_second_write_for_test(vcpu)?;
            }
            Ok(())
        }

        pub(crate) fn before_publication<V: Aarch64PersistentCarrier>(
            &self,
            vcpu: &V::Vcpu,
            failed: bool,
            binding: &crate::vcpu_loop::continuation::HvpatchTaskBinding,
        ) {
            let mut observation = self.observation.lock();
            observation.roots_before_publication = vcpu
                .get_sys_reg(SysReg::Ttbr0)
                .ok()
                .zip(vcpu.get_sys_reg(SysReg::Ttbr1).ok())
                .map(|(a, b)| [a, b]);
            observation.cleanup_failed = failed;
            observation.backend_unpublished = binding
                .inspect_backend::<HvpatchTaskEngineBindingState<V>, _>(|_| Ok(()))
                .is_err();
        }

        pub(crate) fn after_publication(&self, backend_retained: bool, worker_retained: bool) {
            let mut observation = self.observation.lock();
            observation.backend_retained = backend_retained;
            observation.worker_retained = worker_retained;
        }
    }

    pub struct Guard(Arc<Probe>);

    impl Guard {
        pub fn observation(&self) -> Observation {
            self.0.observation()
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            ARMED.lock().take();
        }
    }

    pub fn arm(fail_second_write: bool) -> Guard {
        Probe::arm(fail_second_write)
    }
}

type ExecutorLifecycleMappings<V> = crate::vcpu_loop::thread_lifecycle::CarrierLifecycleMappings<
    <<V as Aarch64PersistentCarrier>::ExecutorFactoryAuthority as Aarch64ExecutorFactory<V>>::MetadataAccess,
>;

pub(crate) struct HvpatchPersistentExecutorFactory<V: Aarch64PersistentCarrier> {
    authority: V::ExecutorFactoryAuthority,
    lifecycle_mappings: Option<Arc<ExecutorLifecycleMappings<V>>>,
}

#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    expect(
        dead_code,
        reason = "the soft carrier instantiates it in S3-P2 (#3368)"
    )
)]
impl<V: Aarch64PersistentCarrier> HvpatchPersistentExecutorFactory<V> {
    pub(crate) fn new(authority: V::ExecutorFactoryAuthority) -> Self {
        let lifecycle_mappings = authority.reservation_metadata_access().map(|access| {
            Arc::new(crate::vcpu_loop::thread_lifecycle::carrier_lifecycle_mappings::<V>(access))
        });
        Self {
            authority,
            lifecycle_mappings,
        }
    }
}

struct HvpatchResidentTaskRecord<V: Aarch64PersistentCarrier> {
    thread: ThreadKey,
    binding: std::sync::Weak<<HvpatchPersistentExecutor<V> as PersistentExecutor>::TaskBinding>,
    metadata: carrick_aarch64::Aarch64ResidentTaskMetadata,
    /// The stage-1 invalidation the task's last syscall owes to its return
    /// (`carrick_aarch64::resume_invalidation`): issued as it resumes when
    /// it is reaffirmed here, or on this vCPU when it is evicted.
    owed_invalidation: Option<carrick_aarch64::resume_invalidation::ResumeInvalidation>,
}

pub(crate) struct HvpatchPersistentExecutor<V: Aarch64PersistentCarrier> {
    executor_id: ExecutorId,
    lifecycle: Option<V>,
    vcpu: Option<V::Vcpu>,
    current: Option<Aarch64EngineCore<V>>,
    binding: Option<Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding>>,
    cow_invalidation_observer: Option<crate::hvpatch::CowInvalidationObserver>,
    loaded_task_only: Option<Aarch64TaskOnlyEngineState<V>>,
    receipt: ExecutorCpuReceipt,
    vcpu_identity: V::VcpuIdentity,
    owner_token: V::OwnerToken,
    residency_generation: ResidencyGeneration,
    resident_task: Option<HvpatchResidentTaskRecord<V>>,
    /// The guest CPU the executor is bound to, as last noted.
    bound_cpu: Option<u32>,
    // Released after the vCPU and every resident guest reference.
    lifecycle_mappings: Option<Arc<ExecutorLifecycleMappings<V>>>,
}

pub(crate) struct HvpatchResidencyHandle {
    residency: Mutex<Option<TaskCpuResidency>>,
    condvar: parking_lot::Condvar,
}

impl HvpatchResidencyHandle {
    pub(crate) fn new(residency: Option<TaskCpuResidency>) -> Self {
        Self {
            residency: Mutex::new(residency),
            condvar: parking_lot::Condvar::new(),
        }
    }

    pub(crate) fn residency(&self) -> Option<TaskCpuResidency> {
        self.residency.lock().clone()
    }

    pub(crate) fn set_residency(&self, residency: TaskCpuResidency) {
        *self.residency.lock() = Some(residency);
        self.condvar.notify_all();
    }

    pub(crate) fn clear_terminal_residency(&self) {
        *self.residency.lock() = None;
        self.condvar.notify_all();
    }

    // Deadlock freedom proof:
    // Executor B waits for executor A to materialize thread T.
    // Executor A only holds thread T in `Resident` state while actively executing T's quantum
    // or transitioning between quanta at its loop top (eviction on load of another task,
    // destroy, or idle flush before parking in the run queue).
    // In all three transition points, executor A flushes T without acquiring any lock or resource
    // that executor B holds while waiting here. Executor A never waits for executor B.
    // Therefore the wait dependency graph is strictly acyclic and finite-duration (at most
    // one quantum or loop transition), guaranteeing deadlock freedom.
    pub(crate) fn wait_for_materialized(
        &self,
        thread: ThreadKey,
    ) -> Result<Option<carrick_hal::threaded::GuestCpuState>, TrapError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        for _ in 0..128 {
            {
                let guard = self.residency.lock();
                match &*guard {
                    Some(TaskCpuResidency::Materialized(cpu)) => return Ok(Some(cpu.clone())),
                    Some(TaskCpuResidency::Zone {
                        base,
                        record,
                        origin,
                    }) => {
                        return super::residency::materialize_zone(
                            base,
                            *record,
                            *origin,
                            carrick_hal::trap::ZoneRestoreSite::CrossExecutorRecheck,
                        )
                        .map(Some);
                    }
                    None => return Ok(None),
                    Some(TaskCpuResidency::Resident { .. }) => {}
                }
            }
            std::hint::spin_loop();
        }
        let mut guard = self.residency.lock();
        loop {
            match &*guard {
                Some(TaskCpuResidency::Materialized(cpu)) => return Ok(Some(cpu.clone())),
                Some(TaskCpuResidency::Zone {
                    base,
                    record,
                    origin,
                }) => {
                    return super::residency::materialize_zone(
                        base,
                        *record,
                        *origin,
                        carrick_hal::trap::ZoneRestoreSite::CrossExecutorWait,
                    )
                    .map(Some);
                }
                None => return Ok(None),
                Some(TaskCpuResidency::Resident { .. }) => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        carrick_fatal!(
                            "vcpu_loop::cross_executor_residency",
                            "cross-executor residency materialization timed out (> 1 s) for thread {:?}",
                            thread
                        );
                    }
                    let timeout = deadline - now;
                    let _ = self.condvar.wait_for(&mut guard, timeout);
                }
            }
        }
    }
}

pub(crate) struct HvpatchTaskEngineBindingState<V: Aarch64PersistentCarrier> {
    payload: HvpatchTaskEngineBindingPayload<V>,
    residency: Arc<HvpatchResidencyHandle>,
}

enum HvpatchTaskEngineBindingPayload<V: Aarch64PersistentCarrier> {
    Resident(Box<Aarch64TaskEngineState<V>>),
    TaskOnly(Box<Aarch64TaskOnlyEngineState<V>>),
    #[cfg(test)]
    Test,
}

impl<V: Aarch64PersistentCarrier> HvpatchTaskEngineBindingState<V> {
    pub(crate) fn thread_birth_template(
        &mut self,
        cpu: &carrick_hal::threaded::GuestCpuState,
    ) -> Result<Option<crate::vcpu_loop::thread_adoption::BackendBirthTemplate<V>>, TrapError> {
        match &mut self.payload {
            HvpatchTaskEngineBindingPayload::Resident(state) => {
                carrick_aarch64::task_only::resident_thread_birth_template(state, cpu).map(
                    |template| {
                        Some(
                            crate::vcpu_loop::thread_adoption::BackendBirthTemplate::Carrier(
                                Box::new(template),
                            ),
                        )
                    },
                )
            }
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => {
                state.thread_birth_template().map(|template| {
                    Some(
                        crate::vcpu_loop::thread_adoption::BackendBirthTemplate::Carrier(Box::new(
                            template,
                        )),
                    )
                })
            }
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => Ok(Some(
                crate::vcpu_loop::thread_adoption::BackendBirthTemplate::Test,
            )),
        }
    }

    pub(crate) fn preflight_runtime_projection(
        &self,
        cpu: &carrick_hal::threaded::GuestCpuState,
    ) -> Result<(), TrapError> {
        match &self.payload {
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => {
                state.preflight_runtime_projection(cpu)
            }
            HvpatchTaskEngineBindingPayload::Resident(_) => Ok(()),
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => Ok(()),
        }
    }

    pub(crate) fn initial(state: Aarch64TaskEngineState<V>) -> Self {
        Self {
            payload: HvpatchTaskEngineBindingPayload::Resident(Box::new(state)),
            residency: Arc::new(HvpatchResidencyHandle::new(None)),
        }
    }

    pub(crate) fn task_only(state: Aarch64TaskOnlyEngineState<V>) -> Self {
        Self {
            payload: HvpatchTaskEngineBindingPayload::TaskOnly(Box::new(state)),
            residency: Arc::new(HvpatchResidencyHandle::new(None)),
        }
    }

    /// Retire the detached address space AND publish its inventory retirement.
    ///
    /// The two payloads differ in what owns the retirement, not in policy. A
    /// task-only backend was published through the carrier directory and owns a
    /// `HvpatchTaskMmAuthority` whose phase must advance `Active -> Retired`
    /// through its authenticated receipt; dropping that authority while it is
    /// still `Active` aborts the carrier, which is what every forked process
    /// used to do. The initial resident engine has no such published authority,
    /// so its commit is applied directly.
    pub(crate) fn retire_detached_address_space_with(
        &mut self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
        apply_with_receipt: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<
            carrick_hal::FrameInventoryRetirementReceipt,
            TrapError,
        >,
        apply_commit: impl FnOnce(carrick_hal::FrameInventoryCommit<()>) -> Result<(), TrapError>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, TrapError> {
        match &mut self.payload {
            HvpatchTaskEngineBindingPayload::Resident(state) => {
                let (commit, root_receipt) = match root_ticket {
                    Some(ticket) => {
                        let (commit, proof) = V::retire_detached_task_engine_with_root_proof(
                            state,
                            ticket.base(),
                            ticket.size(),
                        )?;
                        let receipt = ticket.redeem(proof).map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "authenticate detached resident root retirement: {error}"
                            ))
                        })?;
                        (commit, Some(receipt))
                    }
                    None => (V::retire_detached_task_engine(state)?, None),
                };
                apply_commit(commit)?;
                // The applied retirement may have emptied the population of a
                // lease an earlier retirement declined; finalize it now.
                V::settle_detached_task_engine_declined_remainders(state)?;
                Ok(root_receipt)
            }
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => {
                // A vfork/`CLONE_VM` task shares another process's kernel mm, so
                // the frame-inventory ledger is not its to retire — the owner
                // retires it. The caller picks this path from STAGE-1
                // ownership, which is a different domain: a task can own a
                // stage-1 root and still share the ledger, and then staging a
                // retirement from that ledger would unmap the owner's live
                // mappings. Ask the authority that actually knows.
                //
                // Reached by `/bin/sh -c`, which vforks: teardown failed with
                // "HVPatch inventory retirement is duplicate or not active
                // (phase=shared_process)" after the guest had already run
                // correctly.
                if state.shares_another_process_inventory() {
                    // Skipping is correct ONLY while the ledger really belongs
                    // to someone else. If a task reaches here still marked
                    // shared after an exec gave it a ledger of its own, this
                    // silently abandons that ledger's rows and the kernel graph
                    // ends up with mappings naming a dead mm.
                    tracing::debug!(
                        target: "carrick::exec",
                        "detached retirement skipped: task shares another process's inventory",
                    );
                    return match root_ticket {
                        Some(ticket) => {
                            let proof = V::retire_detached_task_only_shared_root_with_proof(
                                state,
                                ticket.base(),
                                ticket.size(),
                            )?;
                            ticket.redeem(proof).map(Some).map_err(|error| {
                                TrapError::Hypervisor(format!(
                                    "authenticate detached shared-inventory root retirement: {error}"
                                ))
                            })
                        }
                        None => {
                            V::retire_detached_task_only_shared_rootless_capacity(state)?;
                            Ok(None)
                        }
                    };
                }
                let (commit, root_receipt) = match root_ticket {
                    Some(ticket) => {
                        let (commit, proof) = V::retire_detached_task_only_engine_with_root_proof(
                            state,
                            ticket.base(),
                            ticket.size(),
                        )?;
                        let receipt = ticket.redeem(proof).map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "authenticate detached task-only root retirement: {error}"
                            ))
                        })?;
                        (commit, Some(receipt))
                    }
                    None => (V::retire_detached_task_only_engine(state)?, None),
                };
                state.prepare_inventory_retirement(commit)?;
                state.apply_inventory_retirement(apply_with_receipt)?;
                V::settle_detached_task_only_engine_declined_remainders(state)?;
                Ok(root_receipt)
            }
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => {
                Ok(root_ticket.map(crate::hvpatch::complete_root_for_test))
            }
        }
    }

    pub(crate) fn retire_detached_exec_predecessor(
        &mut self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, TrapError> {
        match &mut self.payload {
            HvpatchTaskEngineBindingPayload::Resident(state) => match root_ticket {
                Some(ticket) => {
                    let proof = V::retire_detached_exec_predecessor_with_root_proof(
                        state,
                        ticket.base(),
                        ticket.size(),
                    )?;
                    ticket.redeem(proof).map(Some).map_err(|error| {
                        TrapError::Hypervisor(format!(
                            "authenticate resident exec predecessor root retirement: {error}"
                        ))
                    })
                }
                None => {
                    V::retire_detached_exec_predecessor(state)?;
                    Ok(None)
                }
            },
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => match root_ticket {
                Some(ticket) => {
                    let proof = V::retire_detached_task_only_exec_predecessor_with_root_proof(
                        state,
                        ticket.base(),
                        ticket.size(),
                    )?;
                    ticket.redeem(proof).map(Some).map_err(|error| {
                        TrapError::Hypervisor(format!(
                            "authenticate task-only exec predecessor root retirement: {error}"
                        ))
                    })
                }
                None => {
                    V::retire_detached_task_only_exec_predecessor(state)?;
                    Ok(None)
                }
            },
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => {
                Ok(root_ticket.map(crate::hvpatch::complete_root_for_test))
            }
        }
    }

    pub(crate) fn cancel_dormant(&mut self) -> Result<(), TrapError> {
        match &mut self.payload {
            HvpatchTaskEngineBindingPayload::Resident(state) => {
                V::cancel_dormant_task_engine(state)
            }
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => {
                V::cancel_dormant_task_only_engine(state)
            }
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => Ok(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_only() -> Self {
        Self {
            payload: HvpatchTaskEngineBindingPayload::Test,
            residency: Arc::new(HvpatchResidencyHandle::new(None)),
        }
    }

    pub(crate) fn residency_handle(&self) -> &Arc<HvpatchResidencyHandle> {
        &self.residency
    }

    pub(crate) fn set_residency(&self, residency: TaskCpuResidency) {
        self.residency.set_residency(residency);
    }
}

impl<V: Aarch64PersistentCarrier> HvpatchPersistentExecutor<V> {
    fn new_unloaded(
        executor_id: ExecutorId,
        lifecycle_mappings: Option<Arc<ExecutorLifecycleMappings<V>>>,
        lifecycle: V,
        vcpu: V::Vcpu,
        vcpu_identity: V::VcpuIdentity,
        owner_token: V::OwnerToken,
    ) -> Self {
        Self {
            executor_id,
            lifecycle_mappings,
            lifecycle: Some(lifecycle),
            vcpu: Some(vcpu),
            current: None,
            binding: None,
            cow_invalidation_observer: None,
            loaded_task_only: None,
            receipt: ExecutorCpuReceipt::default(),
            vcpu_identity,
            owner_token,
            residency_generation: ResidencyGeneration::INITIAL,
            resident_task: None,
            bound_cpu: None,
        }
    }
}

impl<V: Aarch64PersistentCarrier> PersistentExecutorFactory
    for HvpatchPersistentExecutorFactory<V>
{
    type Executor = HvpatchPersistentExecutor<V>;
    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        let executor = registration.id();
        let (lifecycle, vcpu) = self.authority.create_executor_parts()?;
        // Guest EL1 switches a vCPU between address spaces through the
        // carrier's maintenance root (EL1 increment 2).
        carrick_kernel::kernel::publish_idle_root(V::carrier_maintenance_ttbr(&lifecycle)?);
        let vcpu_identity = V::persistent_vcpu_identity(&vcpu);
        let owner_token = V::current_owner_token();
        Ok(HvpatchPersistentExecutor::new_unloaded(
            executor,
            self.lifecycle_mappings.clone(),
            lifecycle,
            vcpu,
            vcpu_identity,
            owner_token,
        ))
    }
}

pub(crate) trait PersistentExecutorFactory: Send + Sync + 'static {
    type Executor: PersistentExecutor;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError>;
}

/// A committed exec's loaded-task retarget, keyed by the running lease. The
/// predecessor is the lease the worker ran (its generation may have rolled
/// over since its binding record was issued); the successor is the record
/// the directory just published, at the successor lease's generation.
pub(crate) struct LoadedExecRetarget<B> {
    #[cfg_attr(
        not(all(feature = "platform-linux", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "only the x86 CPL0 executor keeps a loaded lease generation to check"
        )
    )]
    pub(crate) predecessor: ExecutionGeneration,
    pub(crate) successor: Arc<B>,
    #[cfg_attr(
        not(all(feature = "platform-linux", target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "only the x86 CPL0 executor keeps a loaded lease generation to follow"
        )
    )]
    pub(crate) successor_generation: ExecutionGeneration,
}

pub(crate) trait PersistentExecutor: 'static {
    type TaskBinding: PersistentTaskBinding + Send + Sync + 'static;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError>;

    /// The guest CPU this executor is bound to (`None`: a spare), noted
    /// before each load: the in-guest scheduler places threads by it.
    fn note_bound_cpu(&mut self, _cpu: Option<u32>) {}

    fn run_until_boundary(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError>;

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt;

    fn hardware_kick(&self) -> Result<ExactHardwareKick, TrapError>;

    fn validate_loaded_hardware_identity(&self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Follow the loaded task to its committed exec successor inside the
    /// scheduler's retarget transaction. `retarget` names both sides by the
    /// running lease's execution generations, never a binding record's: a
    /// preemption or park re-keys the record to the lease's successor
    /// generation, so its issue-time generation is stale by then (#3654).
    fn retarget_loaded_task(
        &mut self,
        _retarget: LoadedExecRetarget<Self::TaskBinding>,
    ) -> Result<(), TrapError> {
        Err(TrapError::Hypervisor(
            "persistent executor does not support loaded exec replacement".to_owned(),
        ))
    }

    fn refresh_loaded_affinity(
        &mut self,
        _thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    fn save(&mut self, lease: ThreadExecutionLease) -> Result<SavedRunnable, ExecutorSaveError>;

    fn invalidate_asid(
        &mut self,
        generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError>;

    /// Backend-owned state that the runtime crate cannot inspect (HVF fork
    /// snapshot, vCPU/mailbox owner identity, invariant EL1 state) is audited
    /// here on the executor's owner pthread.
    fn audit_boundary(&mut self) -> Result<(), TrapError>;

    fn detach_loaded_task(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn destroy(self) -> Result<(), TrapError>;

    fn flush_resident_task(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    /// The exact terminal entry has completed and can never resume. Clear its
    /// idle-vCPU residency without taking another snapshot of a retired task.
    fn retire_terminal_resident_task(&mut self, _thread: ThreadKey) -> Result<(), TrapError> {
        Ok(())
    }

    /// Whether this worker has a physical guest idle entry even when it has
    /// no EL1 scheduler zone slot. Most backends park on the host queue.
    fn has_physical_idle_lane(&self) -> bool {
        false
    }

    /// Prepare a physical idle run before the final scheduler recheck. Backends
    /// without an idle vCPU have nothing to arm.
    fn arm_guest_idle(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn disarm_guest_idle(&mut self) {}

    /// Wait for work in the guest (EL1 plan 1d): with no task loaded, run
    /// this executor's vCPU in the EL1 scheduler until it leaves for the
    /// host. `Unsupported`: the backend has no guest scheduler; the executor
    /// parks on the host run queue instead.
    fn wait_in_guest(&mut self) -> Result<GuestIdleExit, TrapError> {
        Ok(GuestIdleExit::Unsupported)
    }

    /// The EL1 zone slot this executor's vCPU leases, if any.
    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        None
    }

    /// The carrier-zone slot (x86 CPL0) of a vCPU that has no guest idle
    /// entry of its own and so leaves the guest while this executor waits on
    /// the host run queue: the slot lends its timed parks for that wait
    /// (#3563).
    fn carrier_away_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        None
    }

    #[cfg(test)]
    fn residency_generation(&self) -> super::residency::ResidencyGeneration {
        super::residency::ResidencyGeneration::INITIAL
    }

    #[cfg(test)]
    fn snapshot_resident_task(
        &mut self,
        _generation: super::residency::ResidencyGeneration,
    ) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
        Err(TrapError::Hypervisor(
            "persistent executor does not support resident snapshot".to_owned(),
        ))
    }
}

/// Typed, counted, named refusal for a ring-owned thread-group member crossing
/// surfaced on an HVF lane that does not yet serve native-owned member
/// forwards (#4118 P0 #1 / #4125).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NativeMemberForwardRefusal {
    pub(crate) lane: &'static str,
    pub(crate) slot: carrick_el1_abi::SlotId,
    pub(crate) record: carrick_el1_abi::RecordRef,
    pub(crate) native: Option<u64>,
}

impl NativeMemberForwardRefusal {
    /// Record one refusal in the carrier's per-zone counter and construct its
    /// typed outcome.
    pub(crate) fn record(
        zone: &carrick_el1_abi::ZoneTables,
        slot: carrick_el1_abi::SlotId,
        record: carrick_el1_abi::RecordRef,
        native: Option<u64>,
        lane: &'static str,
    ) -> Self {
        zone.counters
            .native_member_forward_refusals
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self {
            lane,
            slot,
            record,
            native,
        }
    }

    pub(crate) fn into_runtime_error(self) -> carrick_kernel::run_result::RuntimeError {
        carrick_kernel::run_result::RuntimeError::NativeMemberForwardUnsupported {
            lane: self.lane,
            slot: self.slot.raw(),
            record: self.record.id.raw(),
            incarnation: self.record.incarnation,
            native: self.native,
        }
    }
}

impl std::fmt::Display for NativeMemberForwardRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "native-owned member forward unsupported on {}: slot={} record={} incarnation={} native={:?}",
            self.lane,
            self.slot.raw(),
            self.record.id.raw(),
            self.record.incarnation,
            self.native,
        )
    }
}

/// Classify a non-Halt, non-RootExit EL0 exit returned on an idle persistent
/// AArch64 zone slot (`Aarch64PersistentExecutor::wait_in_guest`).
///
/// When a ring-owned member is `current` on `slot`, every such stop (a
/// syscall forward, an EL0 or stage-1 COW fault, and a non-fault stop such as
/// the `Kicked` exit `run_idle_entry` surfaces at an EL0 boundary EL1 itself
/// requested) is refused with the typed, counted, named
/// [`GuestIdleExit::NativeMemberForwardUnsupported`] outcome rather than
/// misclassified as a hypervisor error (#4118 P0 #1, P1-2). HVF's idle lane
/// does not yet requeue a switched member through the shared
/// `settle_switched_current` disposition that soft A64's `service_stop`
/// uses; until it does, the owner ruling allows only this typed refusal. Any
/// host-owned or unowned unexpected EL0 exit retains the hypervisor diagnostic.
pub(crate) fn classify_persistent_idle_el0_exit(
    zone: &carrick_el1_abi::ZoneTables,
    slot: carrick_el1_abi::SlotId,
    other: carrick_aarch64::Aarch64Exit,
) -> Result<GuestIdleExit, TrapError> {
    if let Some(record) = zone.slot(slot).current()
        && zone.record(record).is_native_owned()
    {
        let native = match &other {
            carrick_aarch64::Aarch64Exit::Syscall { frame, .. } => Some(frame.x8),
            _ => None,
        };
        return Ok(GuestIdleExit::NativeMemberForwardUnsupported(
            NativeMemberForwardRefusal::record(
                zone,
                slot,
                zone.record_ref(record),
                native,
                "persistent_idle",
            ),
        ));
    }
    let held = zone.slot(slot).current().map(|record| {
        let rec = zone.record(record);
        (
            zone.record_ref(record),
            rec.claim(),
            rec.is_native_owned(),
            rec.identity(),
        )
    });
    Err(TrapError::Hypervisor(format!(
        "a vCPU waiting in the guest left at EL0 ({other:?}) with no host task loaded: \
         slot={slot:?} installed_mm={} current=(reference, claim, native, identity) {held:?}",
        zone.installed_space(slot),
    )))
}

/// How an executor's wait in the guest ended ([`PersistentExecutor::wait_in_guest`]).
#[derive(Debug)]
pub(crate) enum GuestIdleExit {
    /// Physical entry was refused before the idle CPU could run.
    DeferEntry(super::carrier::EntryWait),
    /// The vCPU left for the host: host work (a control request, a kick), or
    /// a queued thread that needs this executor. The proof says the slot
    /// holds no switched record, so the executor may park or load on it.
    Idle(SettledIdleSlot),
    /// The stopped physical slot still has a guest owner. The CPL0 leaf
    /// queued a guest KICK vector when a switched record remained; an
    /// installed-space-only transition needs the same armed continuation
    /// without another vector. Neither state permits a host task load.
    OwedKick(OwedKick),
    /// A parked native continuation; physical backing custody survives the lane.
    Service(Box<dyn PendingNativeService>),
    /// The in-ring process owner crossed its authenticated root exit on this
    /// vCPU while no host task was loaded, on an executor whose process
    /// terminal is a host job's (the HVF HVPatch executor): the terminal is
    /// owed to the exiting thread's host job; this executor holds none. A
    /// carrier lane publishes the verdict itself and returns
    /// [`Self::Idle`] instead (`CarrierExecutor::run_idle_lane`, #4123).
    RootExit(IdleRootExit),
    /// A ring-owned thread-group member left an idle HVF vCPU at an EL0
    /// crossing that HVF does not yet route through the shared member-service
    /// owner (#4118 P0 #1 / #4125).
    NativeMemberForwardUnsupported(NativeMemberForwardRefusal),
    /// No guest scheduler on this backend or carrier.
    Unsupported,
}

/// A root exit received on an idle vCPU, settled for handoff to its owner.
///
/// The crossing abandoned EL1's stack on the vCPU, so EL1 never ran its own
/// `leave_space` (switch to the maintenance root, then release the slot's
/// address space). [`Self::settle`] is the only constructor and does both,
/// in that order, after proving the slot holds no switched record (#890).
/// No executor can therefore hand this terminal to its owner (which then
/// installs the same MM on this slot) while the slot still records that MM
/// with no host owner, or while the vCPU's TTBR0 still names its tables.
#[derive(Debug)]
pub(crate) struct IdleRootExit {
    status: carrick_sched_core::process::TerminationStatus,
    binding: carrick_core_abi::ExecutionBinding,
    _settled: SettledIdleSlot,
}

impl IdleRootExit {
    /// The host, with `slot`'s vCPU out of the guest after the crossing.
    /// `leave_root` switches the vCPU to the carrier's maintenance root; it
    /// runs before the occupancy word is retired, so nothing can retire and
    /// free the exiting tables while the vCPU still points at them.
    pub(crate) fn settle(
        slot: carrick_el1_abi::SlotId,
        status: carrick_sched_core::process::TerminationStatus,
        binding: carrick_core_abi::ExecutionBinding,
        leave_root: impl FnOnce() -> Result<(), TrapError>,
    ) -> Result<Self, TrapError> {
        let space = binding
            .mm
            .address_space()
            .ok_or_else(|| TrapError::Hypervisor("root exit names no address space".into()))?;
        let settled = SettledIdleSlot::retire_space(slot, space, "root exit", leave_root)?;
        Ok(Self {
            status,
            binding,
            _settled: settled,
        })
    }

    pub(crate) fn status(&self) -> carrick_sched_core::process::TerminationStatus {
        self.status
    }

    pub(crate) fn binding(&self) -> carrick_core_abi::ExecutionBinding {
        self.binding
    }

    /// The settled slot this crossing proved, once its verdict is applied:
    /// [`Self::settle`] already retired the exiting space and left no
    /// switched record, so the executor may park or load on the slot.
    pub(crate) fn into_settled(self) -> SettledIdleSlot {
        self._settled
    }
}

/// Proof that a guest idle exit left this executor's zone slot with no
/// switched record current (#890) and no address space installed (#1100).
/// The shared executor leaves the slot (`leave_driven_zone_slot`) or loads a
/// task on it after an idle exit, and both are refused while EL1 still has a
/// record switched in there (#885). An idle executor has no task loaded, so
/// a word naming a space is one EL1 left behind: the next idle entry would
/// put the vCPU on the maintenance root under it, and the next switch-in of
/// that space would trust the word.
/// Every backend's idle lane therefore builds [`GuestIdleExit::Idle`]
/// through [`Self::admit`]; how a backend settles a kick that lands on a
/// switched record before it gets here is its own contract (ARM:
/// `carrick_aarch64::owed_kick::run_idle_entry`).
#[derive(Debug)]
pub(crate) struct SettledIdleSlot(());

/// A stopped physical lease that still owes guest settlement. Only the
/// shared issuer creates this token after reading the retained slot.
///
/// ```compile_fail,E0603
/// use carrick_runtime::vcpu_loop::executor::backend::OwedKick;
/// let _: OwedKick = panic!();
/// ```
#[derive(Debug)]
#[must_use = "retain the physical lease and enter its guest scheduler"]
pub(crate) struct OwedKick {
    phase: IdleSettlementPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleSettlementPhase {
    SwitchedRecord,
    InstalledSpace,
}

impl OwedKick {
    pub(crate) fn phase(&self) -> IdleSettlementPhase {
        self.phase
    }
}

/// A stopped carrier's authenticated physical idle slot. The carrier keeps
/// the guest execution lease and retained zone alive for this projection.
pub(crate) trait RetainedIdleSlot {
    fn proof_words(
        &self,
    ) -> (
        carrick_el1_abi::SlotId,
        Option<carrick_el1_abi::RecordId>,
        u64,
    );
}

/// The stopped seat's authority for one shared idle proof decision.
pub(crate) enum IdleProofSource<'seat> {
    /// The process-global ARM zone, authenticated by the seat's slot binding.
    Zone(carrick_el1_abi::SlotId),
    /// A physical peer's retained zone, tied to its stopped CPU lease.
    /// Only the CPL0 seat (`executor/cpl0.rs`) and executor unit tests issue
    /// this view today.
    #[cfg_attr(
        not(any(test, all(feature = "platform-linux", target_arch = "x86_64"))),
        expect(
            dead_code,
            reason = "only the CPL0 seat and executor unit tests issue a retained idle view"
        )
    )]
    Retained(Box<dyn RetainedIdleSlot + 'seat>),
    /// No authenticated zone exposure was supplied by this seat.
    Unexposed(std::marker::PhantomData<&'seat ()>),
}

/// An idle entry or exit refused because its zone slot was not settled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnsettledIdleSlot {
    /// The seat supplied no authenticated guest-zone exposure.
    Unexposed,
    /// EL1 still has a record switched in on the slot.
    SwitchedRecord {
        slot: carrick_el1_abi::SlotId,
        record: carrick_el1_abi::RecordId,
    },
    /// The slot's occupancy word still names `space` (#1100).
    InstalledSpace {
        slot: carrick_el1_abi::SlotId,
        space: u64,
    },
}

impl From<UnsettledIdleSlot> for TrapError {
    fn from(refused: UnsettledIdleSlot) -> Self {
        match refused {
            UnsettledIdleSlot::Unexposed => {
                TrapError::Hypervisor("guest idle seat has no authenticated zone exposure".into())
            }
            UnsettledIdleSlot::SwitchedRecord { slot, record } => TrapError::Hypervisor(format!(
                "guest idle exit retained a switched record: slot={slot:?} record={record:?}"
            )),
            UnsettledIdleSlot::InstalledSpace { slot, space } => TrapError::Hypervisor(format!(
                "guest idle slot {slot:?} still names address space {space} with no task loaded (#1100)"
            )),
        }
    }
}

impl SettledIdleSlot {
    /// The one idle issuer used by the shared executor. CPL0 may owe a guest
    /// scheduler reentry when its stopped physical slot is still occupied;
    /// neither that state nor an unexposed peer mints an idle proof.
    pub(crate) fn admit_source(source: IdleProofSource<'_>) -> Result<GuestIdleExit, TrapError> {
        match source {
            IdleProofSource::Zone(slot) => Self::admit(Some(slot))
                .map(GuestIdleExit::Idle)
                .map_err(TrapError::from),
            IdleProofSource::Retained(zone) => {
                let (slot, current, installed) = zone.proof_words();
                let admitted = Self::admit_words(slot, current, installed);
                #[cfg(feature = "carrier-pool-test-control")]
                tracing::trace!(
                    target: "carrick::idle_proof",
                    slot = ?Some(slot),
                    slot_id = u64::from(slot.raw()),
                    zone_present = true,
                    accepted = admitted.is_ok(),
                    current_present = current.is_some(),
                    current = ?current,
                    installed,
                    "shared idle slot proof admission"
                );
                match admitted {
                    Ok(proof) => Ok(GuestIdleExit::Idle(proof)),
                    Err(UnsettledIdleSlot::SwitchedRecord { .. }) => {
                        Ok(GuestIdleExit::OwedKick(OwedKick {
                            phase: IdleSettlementPhase::SwitchedRecord,
                        }))
                    }
                    Err(UnsettledIdleSlot::InstalledSpace { .. }) => {
                        Ok(GuestIdleExit::OwedKick(OwedKick {
                            phase: IdleSettlementPhase::InstalledSpace,
                        }))
                    }
                    Err(refused) => Err(refused.into()),
                }
            }
            IdleProofSource::Unexposed(_) => Err(UnsettledIdleSlot::Unexposed.into()),
        }
    }

    /// Admit the idle exit of the executor leasing `slot` (`None`: it leases
    /// no zone slot) against the live zone tables.
    pub(crate) fn admit(slot: Option<carrick_el1_abi::SlotId>) -> Result<Self, UnsettledIdleSlot> {
        let zone = carrick_kernel::el1_zone::zone();
        let admitted = Self::admit_in(zone, slot);
        #[cfg(feature = "carrier-pool-test-control")]
        tracing::trace!(
            target: "carrick::idle_proof",
            slot = ?slot,
            zone_present = zone.is_some(),
            accepted = admitted.is_ok(),
            "shared idle slot proof admission"
        );
        admitted
    }

    /// Retire an EL1-installed address space `space` on an idle `slot` whose
    /// vCPU stopped out of the guest without running EL1's `release_space`
    /// (either an idle root-exit crossing or an idle switched-in host crossing).
    /// Proves no switched record remains on `slot`, runs `leave_root` to switch
    /// the vCPU to the carrier maintenance root *before* clearing the slot's
    /// occupancy word via `retire_exited_zone_space`, and returns the admitted
    /// [`SettledIdleSlot`] proof.
    pub(crate) fn retire_space(
        slot: carrick_el1_abi::SlotId,
        space: carrick_sched_core::AddressSpaceKey,
        context: &str,
        leave_root: impl FnOnce() -> Result<(), TrapError>,
    ) -> Result<Self, TrapError> {
        // The crossing hands its installed space to this settlement, so only
        // the switched record is checked here; the word is retired below.
        let settled = Self::admit_crossing(Some(slot)).map_err(|retained| {
            TrapError::Hypervisor(format!(
                "{context} left a switched record on its idle slot: {retained:?}"
            ))
        })?;
        leave_root()?;
        carrick_kernel::kernel::retire_exited_zone_space(slot, space)
            .map_err(|refusal| TrapError::Hypervisor(format!("{context}: {refusal}")))?;
        Ok(settled)
    }

    /// A root-exit crossing on `slot`: it stopped the vCPU with the exiting
    /// space installed on purpose, and [`IdleRootExit::settle`] retires that
    /// word. Only the switched record is checked.
    fn admit_crossing(slot: Option<carrick_el1_abi::SlotId>) -> Result<Self, UnsettledIdleSlot> {
        let (zone, slot) = carrick_kernel::el1_zone::zone()
            .zip(slot)
            .ok_or(UnsettledIdleSlot::Unexposed)?;
        Self::no_switched_record(zone, slot)
    }

    fn admit_in(
        zone: Option<&carrick_el1_abi::ZoneTables>,
        slot: Option<carrick_el1_abi::SlotId>,
    ) -> Result<Self, UnsettledIdleSlot> {
        let (zone, slot) = zone.zip(slot).ok_or(UnsettledIdleSlot::Unexposed)?;
        Self::admit_words(slot, zone.slot(slot).current(), zone.installed_space(slot))
    }

    fn admit_words(
        slot: carrick_el1_abi::SlotId,
        current: Option<carrick_el1_abi::RecordId>,
        installed: u64,
    ) -> Result<Self, UnsettledIdleSlot> {
        if let Some(record) = current {
            return Err(UnsettledIdleSlot::SwitchedRecord { slot, record });
        }
        match installed {
            0 => Ok(Self(())),
            space => Err(UnsettledIdleSlot::InstalledSpace { slot, space }),
        }
    }

    fn no_switched_record(
        zone: &carrick_el1_abi::ZoneTables,
        slot: carrick_el1_abi::SlotId,
    ) -> Result<Self, UnsettledIdleSlot> {
        match zone.slot(slot).current() {
            Some(record) => Err(UnsettledIdleSlot::SwitchedRecord { slot, record }),
            None => Ok(Self(())),
        }
    }
}

#[cfg(test)]
mod settled_idle_tests {
    use super::{IdleProofSource, SettledIdleSlot, TrapError, UnsettledIdleSlot};
    use carrick_el1_abi::{SlotId, ThreadIdentity, ZoneTables};

    fn zone() -> Box<ZoneTables> {
        let layout = std::alloc::Layout::new::<ZoneTables>();
        // SAFETY: all-zero is the valid empty zone.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        }
    }

    /// A backend idle exit that hands the executor a slot on which EL1 still
    /// has a native record switched in is refused by the shared contract,
    /// whichever backend produced it. The executor would otherwise park
    /// into the #885 refused-leave fatal (#890).
    #[test]
    fn idle_exit_with_a_retained_switched_record_is_refused() {
        let zone = zone();
        let slot = SlotId::from_index(1).unwrap();
        zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 0, None, 0, &carrick_sched_core::OwedPasses::new());
        // The record's address space is published and open, so EL1 may
        // install it on the threadless slot (a native-owned record).
        zone.spaces.set_idle_ttbr(0x30000);
        let space = zone.spaces.publish_closed(4, 0x10000, 0x10000).unwrap();
        zone.spaces.open(space);
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 11,
                serial: 1011,
                mm: 4,
                file_table: 5,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        assert!(zone.mark_native_owned(record));
        assert!(
            zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
            Some(record)
        );
        assert_eq!(zone.slot(slot).current(), Some(record));
        assert_eq!(
            SettledIdleSlot::admit_in(Some(&zone), Some(slot)).unwrap_err(),
            UnsettledIdleSlot::SwitchedRecord { slot, record },
            "an idle exit with a switched record was admitted"
        );
    }

    /// An empty authenticated slot is settled; missing exposure is refused.
    #[test]
    fn idle_exit_with_an_empty_slot_is_admitted() {
        let zone = zone();
        let slot = SlotId::from_index(1).unwrap();
        zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 0, None, 0, &carrick_sched_core::OwedPasses::new());
        assert!(SettledIdleSlot::admit_in(Some(&zone), Some(slot)).is_ok());
        let before = (zone.slot(slot).current(), zone.installed_space(slot));
        assert_eq!(
            SettledIdleSlot::admit_in(Some(&zone), None).unwrap_err(),
            UnsettledIdleSlot::Unexposed
        );
        assert_eq!(
            SettledIdleSlot::admit_in(None, Some(slot)).unwrap_err(),
            UnsettledIdleSlot::Unexposed
        );
        assert!(matches!(
            SettledIdleSlot::admit_source(IdleProofSource::Unexposed(std::marker::PhantomData)),
            Err(TrapError::Hypervisor(_))
        ));
        assert_eq!(
            (zone.slot(slot).current(), zone.installed_space(slot)),
            before,
            "refusing an unexposed idle seat leaves its zone untouched"
        );
    }

    /// #3901 / #1100: when EL1 installed a space on an idle slot (e.g. a
    /// switched-in thread exited from `run_idle` directly to the host),
    /// `SettledIdleSlot::retire_space` switches TTBR0 (`leave_root`) *before*
    /// clearing the slot's occupancy word, after which `SettledIdleSlot::admit`
    /// succeeds. Refuses without running `leave_root` if a switched record
    /// still sits on the slot, and refuses if a foreign space is installed.
    #[test]
    fn serial_host_retire_space_orders_root_switch_before_vacate_and_rejects_unsettled() {
        let zone: &'static ZoneTables = Box::leak(zone());
        let slot = SlotId::from_index(1).unwrap();
        zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 0, None, 0, &carrick_sched_core::OwedPasses::new());
        zone.spaces.set_idle_ttbr(0x30000);
        let space_idx = zone.spaces.publish_closed(4, 0x10000, 0x10000).unwrap();
        zone.spaces.open(space_idx);
        let space_key =
            carrick_sched_core::AddressSpaceKey::new(core::num::NonZeroU64::new(4).unwrap());
        let foreign_key =
            carrick_sched_core::AddressSpaceKey::new(core::num::NonZeroU64::new(9).unwrap());

        crate::host_globals_tests::with_test_zone(zone, || {
            // Install space 4 on the idle slot as EL1 does when switching in a thread.
            assert!(zone.install_space(slot, 4).is_some());
            assert_eq!(zone.installed_space(slot), 4);
            assert_eq!(
                SettledIdleSlot::admit(Some(slot)).unwrap_err(),
                UnsettledIdleSlot::InstalledSpace { slot, space: 4 },
                "precondition: an idle slot with an EL1-installed space is refused (#1100)"
            );

            // Negative 1: a switched record still on the slot refuses without calling leave_root.
            let record = zone
                .alloc_record(ThreadIdentity {
                    tid: 17,
                    serial: 1017,
                    mm: 4,
                    file_table: 5,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            assert!(zone.mark_native_owned(record));
            assert!(
                zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            assert_eq!(
                zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
                Some(record)
            );
            let mut called = false;
            assert!(
                SettledIdleSlot::retire_space(slot, space_key, "idle switched exit", || {
                    called = true;
                    Ok(())
                })
                .is_err(),
                "retire_space must refuse while a switched record remains on the slot"
            );
            assert!(
                !called,
                "leave_root must not run while a switched record remains"
            );
            assert_eq!(zone.installed_space(slot), 4);
            let _ = zone.handback_current(slot, record);

            // Negative 2: wrong space key refuses and leaves space 4 installed.
            assert!(
                SettledIdleSlot::retire_space(slot, foreign_key, "idle switched exit", || Ok(()))
                    .is_err(),
                "retire_space must refuse a foreign space key"
            );
            assert_eq!(zone.installed_space(slot), 4);

            // Positive: matching space key runs leave_root *before* vacating occupancy.
            let mut observed_during_leave = 0;
            SettledIdleSlot::retire_space(slot, space_key, "idle switched exit", || {
                observed_during_leave = zone.installed_space(slot);
                Ok(())
            })
            .expect("retire_space should settle the EL1-installed space");
            assert_eq!(
                observed_during_leave, 4,
                "leave_root must switch TTBR0 while occupancy still names space 4"
            );
            assert_eq!(zone.installed_space(slot), 0);
            assert!(
                SettledIdleSlot::admit(Some(slot)).is_ok(),
                "SettledIdleSlot::admit must succeed after retire_space"
            );
        });
    }
}

/// A parked native continuation, finished by the scheduler's kernel.
pub(crate) trait PendingNativeService: core::fmt::Debug {
    fn finish(self: Box<Self>, kernel: &carrick_kernel::kernel::Kernel) -> Result<(), TrapError>;
}

impl<S: carrick_aarch64::persistent::Aarch64NativeService> PendingNativeService for S {
    fn finish(self: Box<Self>, kernel: &carrick_kernel::kernel::Kernel) -> Result<(), TrapError> {
        finish_native_service(*self, kernel)
    }
}

pub(super) fn finish_native_service<S: carrick_aarch64::persistent::Aarch64NativeService>(
    service: S,
    kernel: &carrick_kernel::kernel::Kernel,
) -> Result<(), TrapError> {
    let effects = if matches!(
        service.request().operation,
        carrick_core_abi::service::ServiceOperation::CarrierWork { .. }
    ) {
        let doorbell = carrick_el1_abi::take_host_work_doorbell(usize::from(service.slot().raw()));
        let reply = carrick_kernel::el1_delegation::settle_carrier_work(
            kernel,
            carrick_el1_abi::zone_tables(),
            &service.request(),
            doorbell,
        );
        service.acknowledge_work(reply)?
    } else if matches!(
        service.request().operation,
        carrick_core_abi::service::ServiceOperation::Exec { .. }
    ) {
        service.prepare_exec()?
    } else if matches!(
        service.request().operation,
        carrick_core_abi::service::ServiceOperation::HostFile { .. }
    ) {
        service.serve_host_file()?
    } else if matches!(
        service.request().operation,
        carrick_core_abi::service::ServiceOperation::Entropy { .. }
    ) {
        service.serve_entropy(|record| {
            carrick_kernel::dispatch::serve_native_entropy(record).is_ok()
        })?
    } else {
        service.supply(|zone, _waker, effects| {
            carrick_sched_core::LockWait::complete_object_wake(
                &carrick_kernel::el1_zone::HostLockWait,
                zone,
                effects,
            );
        })?
    };
    for target in effects.sgi_slots() {
        carrick_kernel::el1_zone::resched_slot(target);
    }
    Ok(())
}

/// Which pool edge kicked a worker's hardware run. Every kick goes through
/// [`ExactHardwareKick::kick`] with its source, so a witness can tell the
/// signal pump's kick from the scheduler's wake of the same idle peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HardwareKickSource {
    /// A reschedule request owed when the kick was published.
    Publication,
    /// The pool shutting down.
    Shutdown,
    /// The host signal pump (`ExecutorPool::host_signal_wake`), naming
    /// whether the worker waited as a physical idle peer.
    #[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
    HostSignal { physical_idle: bool },
    /// An exact kick delivered to the worker's current binding.
    Delivery,
    /// A scheduler wake of a physical idle peer.
    GuestIdleWake,
}

pub struct ExactHardwareKick {
    handle: Box<dyn carrick_hal::VcpuKickDyn>,
    pub(crate) raw_vcpu_id: u64,
    pub(crate) owner_thread_port: u32,
    current_owner: fn() -> u32,
}

impl ExactHardwareKick {
    pub(crate) fn new(
        handle: Box<dyn carrick_hal::VcpuKickDyn>,
        raw_vcpu_id: u64,
        owner_thread_port: u32,
    ) -> Result<Self, TrapError> {
        Self::new_with_owner(
            handle,
            raw_vcpu_id,
            owner_thread_port,
            super::current_owner_thread_port,
        )
    }

    fn new_with_owner(
        handle: Box<dyn carrick_hal::VcpuKickDyn>,
        raw_vcpu_id: u64,
        owner_thread_port: u32,
        current_owner: fn() -> u32,
    ) -> Result<Self, TrapError> {
        if owner_thread_port == 0 {
            return Err(TrapError::Hypervisor(
                "hardware kick lacks exact vCPU/Mach owner identity".to_owned(),
            ));
        }
        Ok(Self {
            handle,
            raw_vcpu_id,
            owner_thread_port,
            current_owner,
        })
    }

    pub(crate) fn is_current_owner(&self) -> bool {
        self.owner_thread_port == (self.current_owner)()
    }

    /// Kick the worker's hardware run, recording which pool edge did.
    #[cfg_attr(not(feature = "carrier-pool-test-control"), allow(unused_variables))]
    pub(crate) fn kick(&self, source: HardwareKickSource) {
        // Emitted by the kick itself, not its caller: a caller that skips
        // the kick leaves no record of it (#4010's witness).
        #[cfg(feature = "carrier-pool-test-control")]
        tracing::trace!(
            target: "carrick::hardware_kick",
            vcpu = self.raw_vcpu_id,
            source = ?source,
            "pool kicked a worker's hardware run"
        );
        self.handle.kick();
    }
}

pub(crate) fn restore_worker_vcpu_before_binding_publication<V, B>(
    worker_vcpu: &mut Option<V>,
    vcpu: V,
    backend: B,
    publish: impl FnOnce(B, &mut V) -> Result<(), TrapError>,
) -> Result<(), TrapError> {
    if worker_vcpu.is_some() {
        carrick_fatal!(
            "vcpu_loop::executor_lease",
            "worker vCPU slot unexpectedly occupied prior to binding publication"
        );
    }
    // Exclusive access to the slot spans admission, insertion and callback.
    publish(backend, worker_vcpu.insert(vcpu))
}

/// What a clone rollback found when it went to retire the child's exact
/// published generation.
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy)]
pub(crate) enum FailedCloneRetirement {
    /// The rollback failed the runnable generation itself: the child never
    /// ran, which is the ordinary case.
    Retired,
    /// The generation had already settled TERMINALLY before the rollback
    /// reached it. That is not a rollback failure and never justified killing
    /// the carrier: the generation this rollback exists to retire is already
    /// retired, the child is torn down exactly as before, and the clone still
    /// fails to the guest.
    AlreadySettled(carrick_kernel::kernel::objects::ThreadExecutionState),
}

pub(crate) fn retire_failed_hvpatch_clone_authority(
    scheduler: &Scheduler,
    kernel: &Arc<carrick_kernel::kernel::Kernel>,
    context: &carrick_kernel::kernel::KernelContext,
    generation: ExecutionGeneration,
    retire_binding: impl FnOnce(ThreadKey, ExecutionGeneration),
) -> Result<FailedCloneRetirement, String> {
    let retirement = match scheduler.fail_runnable_exact(
        context.thread().key(),
        generation,
        ExecutionFailure::SnapshotSaveFailed,
    ) {
        Ok(()) => FailedCloneRetirement::Retired,
        // Classified on the TYPED transition error, never on a formatted
        // string: the only refusal that is not a carrier fault is "this exact
        // generation is already terminal".
        Err(SchedulerError::Thread(
            carrick_kernel::kernel::objects::ThreadExecutionError::InvalidTransition {
                operation: "fail_runnable_generation",
                state,
            },
        )) if matches!(
            state,
            carrick_kernel::kernel::objects::ThreadExecutionState::Failed { .. }
                | carrick_kernel::kernel::objects::ThreadExecutionState::Exited { .. }
        ) =>
        {
            FailedCloneRetirement::AlreadySettled(state)
        }
        Err(error) => return Err(format!("fail exact HVPatch clone runnable: {error}")),
    };
    retire_binding(context.thread().key(), generation);
    kernel
        .exit_thread(context, None)
        .map(|_| retirement)
        .map_err(|error| format!("retire exact HVPatch clone Kernel thread: {error}"))
}

impl<V: Aarch64PersistentCarrier> PersistentExecutor for HvpatchPersistentExecutor<V> {
    type TaskBinding = crate::vcpu_loop::continuation::HvpatchTaskBinding;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        if self.current.is_some() || self.binding.is_some() {
            return Err(TrapError::Hypervisor(
                "HVPatch executor already has task authority".into(),
            ));
        }
        // Validate the exact Kernel CPU/MM/ASID image before taking backend,
        // vCPU, ASID-residency, or task-projection authority. A malformed
        // same-generation snapshot must leave the runnable task untouched.
        let initial_cpu = &task.validate_for_load()?.cpu;
        let initial_residency = task.binding().cpu_residency();
        let matches_thread_token = match initial_residency {
            Some(TaskCpuResidency::Resident {
                executor,
                generation,
            }) => executor == self.executor_id && generation == self.residency_generation,
            _ => false,
        };
        let is_same_resident = if let Some(resident) = self.resident_task.as_ref() {
            if resident.thread == task.thread_key() && matches_thread_token {
                true
            } else if resident.thread == task.thread_key() {
                let stale = self.resident_task.take();
                self.issue_resident_invalidation(
                    stale.and_then(|record| record.owed_invalidation),
                )?;
                self.residency_generation = self.residency_generation.next();
                false
            } else {
                self.flush_resident_task()?;
                false
            }
        } else {
            false
        };
        let materialized_cpu = match initial_residency {
            Some(TaskCpuResidency::Resident { executor, .. }) if executor != self.executor_id => {
                task.binding().wait_for_materialized(task.thread_key())?
            }
            Some(TaskCpuResidency::Materialized(cpu)) => Some(cpu),
            // Parked in the in-guest zone: its registers are in the record
            // its handback made host-owned (the job frees it on resume).
            Some(TaskCpuResidency::Zone {
                base,
                record,
                origin,
            }) => Some(super::residency::materialize_zone(
                &base,
                record,
                origin,
                carrick_hal::trap::ZoneRestoreSite::DirectLoad,
            )?),
            _ => None,
        };
        let cpu = materialized_cpu.as_ref().unwrap_or(initial_cpu);
        #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
        native_terminal_test_control::loaded(task.thread_key(), cpu);
        task.binding()
            .inspect_backend::<HvpatchTaskEngineBindingState<V>, _>(|state| {
                state.preflight_runtime_projection(cpu)
            })?;
        let mut asid_load = task.binding().begin_asid_load()?;
        let cow_invalidation_observer = task.binding().cow_invalidation_observer();
        asid_load.arm_hardware_dirty().map_err(|error| {
            TrapError::Hypervisor(format!("HVPatch ASID hardware arm failed: {error}"))
        })?;
        let state = task
            .binding()
            .take_backend::<HvpatchTaskEngineBindingState<V>>()?;
        let vcpu = self
            .vcpu
            .take()
            .ok_or_else(|| TrapError::Hypervisor("HVPatch executor lost worker vCPU".into()))?;
        let resident_record = if is_same_resident {
            self.resident_task.take()
        } else {
            None
        };
        let engine = match state.payload {
            HvpatchTaskEngineBindingPayload::Resident(state) => {
                let lifecycle = self.lifecycle.as_mut().ok_or_else(|| {
                    TrapError::Hypervisor("HVPatch executor lost idle lifecycle".into())
                })?;
                V::attach_task_engine(*state, lifecycle, vcpu)
            }
            HvpatchTaskEngineBindingPayload::TaskOnly(state) => {
                let lifecycle = self.lifecycle.take().ok_or_else(|| {
                    TrapError::Hypervisor("HVPatch task-only load lost worker lifecycle".into())
                })?;
                let identity = task.binding().identity();
                let engine = carrick_aarch64::task_only::attach_task_only_engine(
                    &state,
                    lifecycle,
                    vcpu,
                    identity.mm.raw(),
                    identity.asid_generation,
                    cpu,
                );
                self.loaded_task_only = Some(*state);
                engine
            }
            #[cfg(test)]
            HvpatchTaskEngineBindingPayload::Test => {
                self.vcpu = Some(vcpu);
                let _ = task
                    .binding()
                    .put_backend(HvpatchTaskEngineBindingState::<V>::test_only());
                return Err(TrapError::Hypervisor(
                    "test-only HVPatch backend cannot load on hardware".into(),
                ));
            }
        };
        self.current = Some(engine);
        self.binding = Some(Arc::clone(task.binding()));
        if let Some(resident) = resident_record {
            let engine = self
                .current
                .as_mut()
                .ok_or_else(|| TrapError::Hypervisor("HVPatch load lost attached engine".into()))?;
            engine.reaffirm_resident_task_state_on_live_executor(cpu, &resident.metadata)?;
            engine.adopt_owed_resume_invalidation(resident.owed_invalidation)?;
        } else {
            self.current
                .as_mut()
                .ok_or_else(|| TrapError::Hypervisor("HVPatch load lost attached engine".into()))?
                .overlay_task_state_on_live_executor(cpu)?;
        }
        task.binding().service_pending_cow_invalidation(
            &cow_invalidation_observer,
            |generation| {
                V::invalidate_loaded_asid(
                    self.current.as_mut().ok_or_else(|| {
                        TrapError::Hypervisor(
                            "HVPatch pre-entry invalidation lost loaded engine".into(),
                        )
                    })?,
                    generation.raw(),
                )
            },
        )?;
        self.cow_invalidation_observer = Some(cow_invalidation_observer);
        let task_id = carrick_el1_abi::El1TaskId::from_linux_tid(task.thread_key().tid.raw());
        let generation = carrick_el1_abi::SnapshotGeneration::from_raw(task.generation().raw());
        let file_table = task.lease().file_table_id().map_or(0, |id| id.raw());
        let visible_pid = task.lease().visible_pid().unwrap_or(0);
        let root_generation = carrick_el1_abi::ContextGeneration::new(
            std::num::NonZeroU64::new(task.binding().identity().asid_generation).ok_or_else(
                || TrapError::Hypervisor("loaded task has zero root generation".into()),
            )?,
        );
        if let Some(slot) = self.live_mailbox_slot() {
            carrick_kernel::el1_delegation::publish_current_task(
                slot,
                task_id,
                generation,
                file_table,
                visible_pid,
                task.lease().ptrace_traced(),
                root_generation,
            );
            if let Some(mappings) = &self.lifecycle_mappings {
                let control = task.lease().control_lease().ok_or_else(|| {
                    TrapError::Hypervisor("loaded thread lost lifecycle backing".into())
                })?;
                if control.visible_tid().is_none() {
                    let tid = task.lease().visible_tid().ok_or_else(|| {
                        TrapError::Hypervisor("loaded thread lost namespace identity".into())
                    })?;
                    if !control.publish_visible_tid(tid) {
                        return Err(TrapError::Hypervisor(
                            "loaded thread changed lifecycle identity".into(),
                        ));
                    }
                }
                mappings.publish(slot, control).map_err(|error| {
                    TrapError::Hypervisor(format!(
                        "lifecycle metadata publication failed: {error:?}"
                    ))
                })?;
            }
            let engine = self
                .current
                .as_ref()
                .ok_or_else(|| TrapError::Hypervisor("HVPatch load lost attached engine".into()))?;
            publish_zone_slot(
                CarrierStoppedSlot {
                    carrier: engine.vm(),
                    vcpu: self.vcpu_identity,
                },
                slot,
                task.binding().identity().mm,
                task.thread_key().serial,
                self.bound_cpu,
                task.lease()
                    .control_lease()
                    .ok_or_else(|| {
                        TrapError::Hypervisor("loaded thread lost affinity authority".into())
                    })?
                    .affinity_source(),
                zone_slot_driver(self.executor_id),
            )?;
            attach_loaded_affinity_route(slot, |slot| task.lease().attach_affinity_slot(slot))?;
        }
        asid_load.mark_resident().map_err(|error| {
            self.clear_live_current_task();
            TrapError::Hypervisor(format!("HVPatch ASID residence commit failed: {error}"))
        })?;
        crate::HVPATCH_TASK_LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn note_bound_cpu(&mut self, cpu: Option<u32>) {
        self.bound_cpu = cpu;
    }

    fn run_until_boundary(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let quantum = Arc::clone(
            self.binding
                .as_ref()
                .ok_or_else(|| {
                    TrapError::Hypervisor("HVPatch executor has no task binding".into())
                })?
                .quantum(),
        );
        let mut control = HvpatchQuantumControl {
            need_resched,
            submission,
            binding: Some(
                self.binding
                    .as_ref()
                    .unwrap_or_else(|| {
                        carrick_fatal!(
                            "vcpu_loop::executor_lease",
                            "HvpatchPersistentExecutor task binding disappeared between quantum setup and control construction: executor_id={:?}",
                            self.executor_id
                        );
                    }),
            ),
            cow_invalidation_observer: self.cow_invalidation_observer.as_ref(),
        };
        let engine = self
            .current
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("HVPatch executor lost loaded engine".into()))?;
        let exit = quantum.poll_quantum_with_engine(engine, &mut control);
        if let Some(slot) = carrick_hal::ThreadedEngine::mailbox_slot(engine)
            .and_then(carrick_el1_abi::SlotId::from_index)
            && let Some(service) = V::take_worker_native_service(engine.vm(), slot)?
        {
            finish_native_service(service, submission.scheduler.kernel())?;
        }
        Ok(exit)
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        std::mem::take(&mut self.receipt)
    }

    fn hardware_kick(&self) -> Result<ExactHardwareKick, TrapError> {
        let (handle, vcpu_identity, owner_token) = if let Some(engine) = self.current.as_ref() {
            V::persistent_hardware_kick(engine)
        } else if let Some(vcpu) = self.vcpu.as_ref() {
            V::persistent_vcpu_hardware_kick(vcpu)
        } else {
            return Err(TrapError::Hypervisor(
                "HVPatch hardware kick requested without worker vCPU".into(),
            ));
        };
        if vcpu_identity != self.vcpu_identity || owner_token != self.owner_token {
            return Err(TrapError::Hypervisor(
                "HVPatch hardware kick identity drifted from worker owner".into(),
            ));
        }
        ExactHardwareKick::new_with_owner(
            Box::new(handle),
            V::hardware_kick_vcpu_id(vcpu_identity),
            V::hardware_kick_owner_id(owner_token),
            || V::hardware_kick_owner_id(V::current_owner_token()),
        )
    }

    fn retarget_loaded_task(
        &mut self,
        retarget: LoadedExecRetarget<Self::TaskBinding>,
    ) -> Result<(), TrapError> {
        let binding = retarget.successor;
        if self.current.is_none() || self.binding.is_none() {
            return Err(TrapError::Hypervisor(
                "HVPatch exec replacement has no loaded worker task".into(),
            ));
        }
        self.validate_loaded_hardware_identity()?;
        // Exec keeps the thread (and its tid) loaded on this vCPU: the record
        // stays published, and the kernel updates its file table when exec
        // installs the close-on-exec successor (`replace_resources`).
        // The successor image is a new address space: its zone key follows.
        self.binding = Some(binding);
        Ok(())
    }

    fn refresh_loaded_affinity(
        &mut self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        let Some(index) = self.live_mailbox_slot() else {
            return Ok(());
        };
        let Some(slot) = carrick_sched_core::SlotId::from_index(index) else {
            return Ok(());
        };
        let control = thread.control_lease();
        // Retire the predecessor source before mapping retirement can release it.
        if let Some(zone) = carrick_kernel::el1_zone::zone() {
            // Kick the idle CPUs the publication's lock release owes a scan
            // (#3083), as every host zone operation does.
            let passes = carrick_sched_core::OwedPasses::new();
            zone.publish_slot_with_affinity(
                slot,
                0,
                self.bound_cpu,
                carrick_sched_core::affinity_source::AffinitySource::UNBOUND,
                &passes,
            );
            passes.deliver(carrick_kernel::el1_zone::resched_slot);
        }
        if let Some(mappings) = &self.lifecycle_mappings {
            mappings.publish(index, control.clone()).map_err(|e| {
                TrapError::Hypervisor(format!("exec affinity metadata publication failed: {e:?}"))
            })?;
        }
        let binding = self
            .binding
            .as_ref()
            .ok_or_else(|| TrapError::Hypervisor("exec affinity lost task binding".into()))?;
        let source = control.affinity_source();
        let mm = binding.identity().mm.raw();
        let zone_enabled = carrick_kernel::el1_zone::zone().is_some();
        let mm = if zone_enabled { mm } else { 0 };
        if let Some(zone) = carrick_el1_abi::zone_tables() {
            if !zone_enabled {
                zone.slot(slot)
                    .set_sgi_target(carrick_sched_core::HOST_RESCHEDULE_TARGET);
            }
            let passes = carrick_sched_core::OwedPasses::new();
            zone.publish_slot_with_affinity(slot, mm, self.bound_cpu, source, &passes);
            passes.deliver(carrick_kernel::el1_zone::resched_slot);
        }
        carrick_el1_abi::publish_zone_identity(index, mm, thread.key().serial.raw());
        attach_loaded_affinity_route(index, |slot| thread.attach_affinity_slot(slot))?;
        Ok(())
    }

    fn validate_loaded_hardware_identity(&self) -> Result<(), TrapError> {
        let engine = self.current.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch loaded identity audit has no live vCPU".into())
        })?;
        let (_, vcpu_identity, owner_token) = V::persistent_hardware_kick(engine);
        if vcpu_identity != self.vcpu_identity || owner_token != self.owner_token {
            return Err(TrapError::Hypervisor(
                "HVPatch loaded vCPU/Mach identity drifted before exec retarget".into(),
            ));
        }
        Ok(())
    }

    fn save(
        &mut self,
        mut lease: ThreadExecutionLease,
    ) -> Result<SavedRunnable, ExecutorSaveError> {
        // The task leaves this vCPU: it no longer occupies the vCPU's
        // execution slot, even if it stays admitted (preempted at a syscall
        // boundary) or its registers stay resident here.
        if let Some(binding) = self.binding.as_ref() {
            binding.quantum().end_residency();
        }
        let Some(engine) = self.current.as_mut() else {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor("HVPatch save without loaded engine".into()),
                lease,
            ));
        };
        let (mm, asid_generation) = match lease.task_state_authority() {
            Ok(authority) => authority,
            Err(error) => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor(error.to_string()),
                    lease,
                ));
            }
        };
        #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
        if let Some(binding) = &self.binding
            && let Err(error) =
                native_terminal_test_control::saved(lease.thread_key(), binding, engine)
        {
            return Err(ExecutorSaveError::new(error, lease));
        }
        // Zone records and host terminal continuations have explicit save
        // authority. Neither may remain lazily resident on hardware that EL1
        // can have switched to another task or the carrier maintenance root.
        let saved_residency = match self
            .binding
            .as_ref()
            .and_then(|binding| {
                binding.take_cpu_save().map(|save| {
                    save.into_residency(binding, || engine.snapshot_guest_state_for_publication())
                })
            })
            .transpose()
        {
            Ok(saved) => saved,
            Err(error) => return Err(ExecutorSaveError::new(error, lease)),
        };
        if let Some(TaskCpuResidency::Materialized(cpu)) = &saved_residency
            && let Err(error) = lease.replace_task_state(MigratableTaskState {
                cpu: cpu.clone(),
                mm,
                asid_generation,
            })
        {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor(error.to_string()),
                lease,
            ));
        }
        let terminal_save = matches!(&saved_residency, Some(TaskCpuResidency::Materialized(_)));
        let metadata = match engine.extract_resident_task_metadata_for_lazy_save() {
            Ok(metadata) => metadata,
            Err(error) => {
                let captured = match &saved_residency {
                    Some(TaskCpuResidency::Materialized(cpu)) => Ok(cpu.clone()),
                    _ => engine.snapshot_task_state_from_live_executor(),
                };
                let cpu = match captured {
                    Ok(cpu) => cpu,
                    Err(_) => return Err(ExecutorSaveError::new(error, lease)),
                };
                if let Err(replace_err) = lease.replace_task_state(MigratableTaskState {
                    cpu,
                    mm,
                    asid_generation,
                }) {
                    return Err(ExecutorSaveError::new(
                        TrapError::Hypervisor(replace_err.to_string()),
                        lease,
                    ));
                }
                return Err(ExecutorSaveError::new(error, lease));
            }
        };
        // A zone-saved task may resume through the EL1 scheduler, never
        // through this vCPU's syscall return: issue its owed invalidation
        // now. A resident one keeps it for its return here.
        let owed_invalidation = if saved_residency.is_some() {
            if let Err(error) = engine.settle_owed_resume_invalidation() {
                return Err(ExecutorSaveError::new(error, lease));
            }
            None
        } else {
            engine.take_owed_resume_invalidation()
        };
        if let Err(error) = engine.restore_persistent_executor_invariants() {
            return Err(ExecutorSaveError::new(error, lease));
        }
        let engine = self.current.take().unwrap_or_else(|| {
            carrick_fatal!(
                "vcpu_loop::executor_lease",
                "HvpatchPersistentExecutor missing active engine during save transition: executor_id={:?}",
                self.executor_id
            );
        });
        let Some(binding) = self.binding.take() else {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor("HVPatch save lost task binding".into()),
                lease,
            ));
        };
        self.cow_invalidation_observer = None;
        if let Some(slot) = V::leased_mailbox_slot(&engine) {
            carrick_kernel::el1_delegation::clear_current_task(slot);
        }
        let (backend, vcpu) = if let Some(task_only) = self.loaded_task_only.take() {
            let (lifecycle, vcpu) =
                carrick_aarch64::task_only::detach_task_only_engine(&task_only, engine);
            if self.lifecycle.replace(lifecycle).is_some() {
                carrick_fatal!(
                    "vcpu_loop::executor_lease",
                    "HvpatchPersistentExecutor lifecycle slot unexpectedly occupied during engine detachment in save: executor_id={:?}",
                    self.executor_id
                );
            }
            (HvpatchTaskEngineBindingState::task_only(task_only), vcpu)
        } else {
            let lifecycle = self
                .lifecycle
                .as_mut()
                .unwrap_or_else(|| {
                    carrick_fatal!(
                        "vcpu_loop::executor_lease",
                        "HvpatchPersistentExecutor missing lifecycle state during engine detachment in save: executor_id={:?}",
                        self.executor_id
                    );
                });
            let (state, vcpu) = V::detach_task_engine(engine, lifecycle);
            (HvpatchTaskEngineBindingState::initial(state), vcpu)
        };
        match saved_residency {
            Some(residency) => {
                backend.set_residency(residency);
                self.resident_task = None;
                self.residency_generation = self.residency_generation.next();
            }
            None => {
                backend.set_residency(TaskCpuResidency::Resident {
                    executor: self.executor_id,
                    generation: self.residency_generation,
                });
                self.resident_task = Some(HvpatchResidentTaskRecord {
                    thread: lease.thread_key(),
                    binding: Arc::downgrade(&binding),
                    metadata,
                    owed_invalidation,
                });
            }
        }
        #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
        let probe = terminal_save
            .then(terminal_save_test_control::Probe::take)
            .flatten();
        let publication = restore_worker_vcpu_before_binding_publication(
            &mut self.vcpu,
            vcpu,
            backend,
            |backend, worker_vcpu| {
                // A materialized terminal has no resident record left to
                // vacate later, including when it migrates to another worker.
                // Clear both hardware roots before publishing that state.
                #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
                if let Some(probe) = &probe {
                    let lifecycle = self
                        .lifecycle
                        .as_ref()
                        .ok_or_else(|| TrapError::Hypervisor("test save lost lifecycle".into()))?;
                    probe.prepare::<V>(lifecycle, worker_vcpu, &binding)?;
                }
                let vacated = if terminal_save {
                    self.lifecycle
                        .as_ref()
                        .ok_or_else(|| {
                            TrapError::Hypervisor("terminal save lost worker lifecycle".into())
                        })
                        .and_then(|lifecycle| {
                            V::retire_terminal_resident_vcpu_root(lifecycle, worker_vcpu)
                        })
                } else {
                    Ok(())
                };
                // Even a failed register write must retain the detached MM
                // and worker ownership for executor-failure settlement.
                #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
                if let Some(probe) = &probe {
                    probe.before_publication::<V>(worker_vcpu, vacated.is_err(), &binding);
                }
                binding.put_backend(backend)?;
                vacated
            },
        );
        #[cfg(all(feature = "test-support", target_os = "macos", target_arch = "aarch64"))]
        if let Some(probe) = probe {
            probe.after_publication(
                binding
                    .inspect_backend::<HvpatchTaskEngineBindingState<V>, _>(|backend| {
                        let Some(TaskCpuResidency::Materialized(cpu)) =
                            backend.residency_handle().residency()
                        else {
                            return Err(TrapError::Hypervisor(
                                "terminal save lost materialized CPU".into(),
                            ));
                        };
                        backend.preflight_runtime_projection(&cpu)
                    })
                    .is_ok(),
                self.vcpu
                    .as_ref()
                    .is_some_and(|vcpu| V::persistent_vcpu_identity(vcpu) == self.vcpu_identity),
            );
        }
        if let Err(error) = publication {
            return Err(ExecutorSaveError::new(error, lease));
        }
        Ok(SavedRunnable::new(lease))
    }

    fn invalidate_asid(
        &mut self,
        generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        let lifecycle = self.lifecycle.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("ASID invalidation lost idle worker lifecycle".into())
        })?;
        let vcpu = self.vcpu.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("ASID invalidation lost idle worker vCPU".into())
        })?;
        V::invalidate_worker_asid(lifecycle, vcpu, generation.raw())
    }
    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        if self.current.is_some()
            || self.binding.is_some()
            || self.loaded_task_only.is_some()
            || self.lifecycle.is_none()
            || self.vcpu.is_none()
        {
            return Err(TrapError::Hypervisor(
                "dirty HVPatch executor boundary".into(),
            ));
        }
        let vcpu = self.vcpu.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "vcpu_loop::executor_lease",
                "HvpatchPersistentExecutor missing vCPU handle during boundary audit: executor_id={:?}",
                self.executor_id
            );
        });
        if V::persistent_vcpu_identity(vcpu) != self.vcpu_identity
            || V::current_owner_token() != self.owner_token
        {
            return Err(TrapError::Hypervisor(
                "HVPatch executor vCPU/Mach owner identity drifted".into(),
            ));
        }
        self.lifecycle
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::executor_lease",
                    "HvpatchPersistentExecutor missing active engine during boundary audit: executor_id={:?}",
                    self.executor_id
                );
            })
            .audit_persistent_executor_idle()?;
        Ok(())
    }

    fn detach_loaded_task(&mut self) -> Result<(), TrapError> {
        self.clear_live_current_task();
        if let Some(mut engine) = self.current.take() {
            let _ = engine.restore_persistent_executor_invariants();
            let (backend, vcpu) = if let Some(task_only) = self.loaded_task_only.take() {
                let (lifecycle, vcpu) =
                    carrick_aarch64::task_only::detach_task_only_engine(&task_only, engine);
                if self.lifecycle.replace(lifecycle).is_some() {
                    return Err(TrapError::Hypervisor(
                        "HvpatchPersistentExecutor lifecycle slot unexpectedly occupied during engine detachment in detach_loaded_task".into(),
                    ));
                }
                (HvpatchTaskEngineBindingState::task_only(task_only), vcpu)
            } else {
                let lifecycle = self
                    .lifecycle
                    .as_mut()
                    .ok_or_else(|| {
                        TrapError::Hypervisor(
                            "HvpatchPersistentExecutor missing lifecycle state during engine detachment in detach_loaded_task".into(),
                        )
                    })?;
                let (state, vcpu) = V::detach_task_engine(engine, lifecycle);
                (HvpatchTaskEngineBindingState::initial(state), vcpu)
            };
            if let Some(binding) = self.binding.take() {
                self.cow_invalidation_observer = None;
                let _ = binding.put_backend(backend);
            }
            if self.vcpu.replace(vcpu).is_some() {
                return Err(TrapError::Hypervisor(
                    "HvpatchPersistentExecutor vCPU slot unexpectedly occupied during engine detachment in detach_loaded_task".into(),
                ));
            }
        }
        Ok(())
    }

    fn destroy(mut self) -> Result<(), TrapError> {
        self.clear_live_current_task();
        if let Some(mut engine) = self.current.take() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                engine.snapshot_task_state_from_live_executor()
            }));
            let (backend, vcpu) = if let Some(task_only) = self.loaded_task_only.take() {
                let (lifecycle, vcpu) =
                    carrick_aarch64::task_only::detach_task_only_engine(&task_only, engine);
                if self.lifecycle.replace(lifecycle).is_some() {
                    carrick_fatal!(
                        "vcpu_loop::executor_lease",
                        "HvpatchPersistentExecutor lifecycle slot unexpectedly occupied during engine detachment in destroy: executor_id={:?}",
                        self.executor_id
                    );
                }
                (HvpatchTaskEngineBindingState::task_only(task_only), vcpu)
            } else {
                let lifecycle = self
                    .lifecycle
                    .as_mut()
                    .unwrap_or_else(|| {
                        carrick_fatal!(
                            "vcpu_loop::executor_lease",
                            "HvpatchPersistentExecutor missing lifecycle state during engine detachment in destroy: executor_id={:?}",
                            self.executor_id
                        );
                    });
                let (state, vcpu) = V::detach_task_engine(engine, lifecycle);
                (HvpatchTaskEngineBindingState::initial(state), vcpu)
            };
            if let Some(binding) = self.binding.take() {
                self.cow_invalidation_observer = None;
                let _ = binding.put_backend(backend);
            }
            self.vcpu = Some(vcpu);
        }
        let _ = self.flush_resident_task();
        let mut vcpu = self
            .vcpu
            .take()
            .ok_or_else(|| TrapError::Hypervisor("destroy missing worker vCPU".into()))?;
        let lifecycle = self
            .lifecycle
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("destroy missing worker lifecycle".into()))?;
        V::destroy_worker_vcpu(lifecycle, &mut vcpu);
        Ok(())
    }

    fn wait_in_guest(&mut self) -> Result<GuestIdleExit, TrapError> {
        if carrick_kernel::el1_zone::zone().is_none() {
            return Ok(GuestIdleExit::Unsupported);
        }
        if self.current.is_some() || self.binding.is_some() {
            return Err(TrapError::Hypervisor(
                "HVPatch executor waited in the guest with a task loaded".into(),
            ));
        }
        // The idle entry overwrites the vCPU's registers: a task still
        // resident on them is saved first.
        self.flush_resident_task()?;
        let (Some(slot), Some(zone)) = (self.zone_slot(), carrick_kernel::el1_zone::zone()) else {
            return Ok(GuestIdleExit::Unsupported);
        };
        let frame = carrick_el1_abi::prepare_idle_entry(usize::from(slot.raw()))
            .ok_or_else(|| TrapError::Hypervisor("idle entry without the EL1 region".into()))?;
        if let Some(lifecycle) = &self.lifecycle {
            lifecycle.bind_zone_slot_vcpu(usize::from(slot.raw()), self.vcpu_identity);
        }
        // No address space is installed at entry, and that is checked, not
        // assumed (#1100): the idle entry re-roots the vCPU on the
        // maintenance root, so a word left naming a space would let the next
        // switch-in of that space trust it. A host-owned thread leaves for
        // this executor to load; a record with a published native owner may
        // install its own MM and run directly from the zone.
        let _vacant_at_entry = SettledIdleSlot::admit(Some(slot))?;
        prepare_zone_driver(slot, zone_driver(self.executor_id))?;
        let passes = carrick_sched_core::OwedPasses::new();
        zone.drive_and_publish(
            slot,
            zone_driver(self.executor_id),
            0,
            self.bound_cpu,
            carrick_sched_core::AffinitySource::UNBOUND,
            &passes,
        );
        passes.deliver(carrick_kernel::el1_zone::resched_slot);
        let lifecycle = self
            .lifecycle
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("HVPatch executor lost idle lifecycle".into()))?;
        carrick_kernel::kernel::publish_idle_root(V::carrier_maintenance_ttbr(lifecycle)?);
        let vcpu = self
            .vcpu
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("HVPatch executor lost worker vCPU".into()))?;
        zone.enter_guest(slot);
        let exit = V::run_worker_idle_entry(lifecycle, vcpu, frame);
        let passes = carrick_sched_core::OwedPasses::new();
        zone.leave_guest(slot, &carrick_kernel::el1_zone::HostLockWait, &passes);
        passes.deliver(carrick_kernel::el1_zone::resched_slot);
        if let Ok(ref outcome) = exit
            && !matches!(outcome, carrick_aarch64::Aarch64Exit::Halt)
        {
            // Preserve the raw exit before taking an owned service notice.
            // This also diagnoses exits without an authenticated continuation.
            let record = zone.slot(slot).current();
            let native_owned = record.is_some_and(|id| zone.record(id).is_native_owned());
            let (kind, syndrome, far) = match outcome {
                carrick_aarch64::Aarch64Exit::Syscall { .. } => (1, 0, 0),
                carrick_aarch64::Aarch64Exit::EL0Fault { syndrome, far, .. } => {
                    (2, *syndrome, *far)
                }
                carrick_aarch64::Aarch64Exit::Stage1CowFault { syndrome, far } => {
                    (3, *syndrome, *far)
                }
                _ => (4, 0, 0),
            };
            carrick_kernel::event_ring::rec_zone_idle_exit(
                u32::from(slot.raw()),
                record.map_or(0, carrick_el1_abi::RecordId::raw),
                kind,
                native_owned,
                syndrome,
                far,
            );
        }
        if let Some(service) = V::take_worker_native_service(lifecycle, slot)? {
            exit?;
            return Ok(GuestIdleExit::Service(Box::new(service)));
        }
        match exit? {
            carrick_aarch64::Aarch64Exit::Halt => {
                Ok(GuestIdleExit::Idle(SettledIdleSlot::admit(Some(slot))?))
            }
            // A native-owned record ran at EL0 from the zone and its owner
            // ended the process here. The crossing never re-enters this guest
            // stack; `IdleRootExit::settle` proves the slot settled and does
            // the root switch and space release EL1 no longer can.
            carrick_aarch64::Aarch64Exit::NativeRootExit { status, binding } => Ok(
                GuestIdleExit::RootExit(IdleRootExit::settle(slot, status, binding, || {
                    V::retire_idle_root_exit_vcpu_root(lifecycle, vcpu)
                })?),
            ),
            other => classify_persistent_idle_el0_exit(zone, slot, other),
        }
    }

    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        self.live_mailbox_slot()
            .and_then(carrick_el1_abi::SlotId::from_index)
    }

    fn flush_resident_task(&mut self) -> Result<(), TrapError> {
        if let Some(mut resident) = self.resident_task.take() {
            self.issue_resident_invalidation(resident.owed_invalidation.take())?;
            let vcpu = self.vcpu.as_ref().ok_or_else(|| {
                TrapError::Hypervisor("flush resident task missing worker vCPU".into())
            })?;
            let cpu = resident.metadata.snapshot_guest_cpu(vcpu)?;
            if let Some(binding) = resident.binding.upgrade() {
                binding.set_cpu_residency(TaskCpuResidency::Materialized(cpu));
            }
            self.residency_generation = self.residency_generation.next();
        }
        Ok(())
    }

    fn retire_terminal_resident_task(&mut self, thread: ThreadKey) -> Result<(), TrapError> {
        let Some(mut resident) = self.resident_task.take() else {
            return Ok(());
        };
        if resident.thread != thread {
            self.resident_task = Some(resident);
            return Err(TrapError::Hypervisor(format!(
                "terminal resident record belongs to a different thread: expected={thread:?}"
            )));
        }
        let result = (|| {
            self.issue_resident_invalidation(resident.owed_invalidation.take())?;
            let lifecycle = self.lifecycle.as_ref().ok_or_else(|| {
                TrapError::Hypervisor("terminal resident root missing worker lifecycle".into())
            })?;
            let vcpu = self.vcpu.as_mut().ok_or_else(|| {
                TrapError::Hypervisor("terminal resident root missing worker vCPU".into())
            })?;
            V::retire_terminal_resident_vcpu_root(lifecycle, vcpu)?;
            if let Some(binding) = resident.binding.upgrade() {
                binding.clear_terminal_cpu_residency()?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.resident_task = Some(resident);
            return Err(error);
        }
        self.residency_generation = self.residency_generation.next();
        Ok(())
    }

    #[cfg(test)]
    fn residency_generation(&self) -> ResidencyGeneration {
        self.residency_generation
    }

    #[cfg(test)]
    fn snapshot_resident_task(
        &mut self,
        generation: ResidencyGeneration,
    ) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
        if generation != self.residency_generation {
            return Err(TrapError::Hypervisor("stale residency generation".into()));
        }
        let Some(mut resident) = self.resident_task.take() else {
            return Err(TrapError::Hypervisor("no resident task on executor".into()));
        };
        self.issue_resident_invalidation(resident.owed_invalidation.take())?;
        let vcpu = self.vcpu.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("snapshot resident task missing worker vCPU".into())
        })?;
        let cpu = resident.metadata.snapshot_guest_cpu(vcpu)?;
        if let Some(binding) = resident.binding.upgrade() {
            binding.set_cpu_residency(TaskCpuResidency::Materialized(cpu.clone()));
        }
        self.residency_generation = self.residency_generation.next();
        Ok(cpu)
    }
}

impl<V: Aarch64PersistentCarrier> Drop for HvpatchPersistentExecutor<V> {
    fn drop(&mut self) {
        self.clear_live_current_task();
    }
}

impl<V: Aarch64PersistentCarrier> HvpatchPersistentExecutor<V> {
    /// Issue, on this idle executor's vCPU, the invalidation a resident task
    /// evicted before its syscall return still owes.
    fn issue_resident_invalidation(
        &mut self,
        owed: Option<carrick_aarch64::resume_invalidation::ResumeInvalidation>,
    ) -> Result<(), TrapError> {
        let Some(owed) = owed else {
            return Ok(());
        };
        let lifecycle = self.lifecycle.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("owed invalidation lost idle worker lifecycle".into())
        })?;
        let vcpu = self.vcpu.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("owed invalidation lost idle worker vCPU".into())
        })?;
        V::invalidate_worker_asid(lifecycle, vcpu, owed.asid())?;
        owed.complete_by_host();
        Ok(())
    }

    /// The mailbox slot of the vCPU this executor holds right now, loaded or
    /// idle. Read at every use, never cached: M:N reclaim and fork rebuild
    /// give the vCPU a fresh mailbox lease, and a slot number kept from an
    /// earlier lease names another executor's vCPU, whose EL1 would then
    /// resolve its thread's fds through this executor's file table.
    fn live_mailbox_slot(&self) -> Option<usize> {
        match (&self.current, &self.vcpu) {
            (Some(engine), _) => V::leased_mailbox_slot(engine),
            (None, Some(vcpu)) => V::worker_mailbox_slot(vcpu),
            (None, None) => None,
        }
    }

    /// Empty the current-task record of the slot this executor's vCPU leases.
    /// A vCPU without a lease has no record (it ended with the lease).
    fn clear_live_current_task(&self) {
        if let Some(slot) = self.live_mailbox_slot() {
            carrick_kernel::el1_delegation::clear_current_task(slot);
        }
    }
}

thread_local! {
    /// The EL1 zone slot this executor thread drives now, with its driver
    /// identity: the mailbox slot of the vCPU it last loaded a task on or
    /// waits in the guest on. A slot follows its mailbox lease, so an
    /// executor may drive different slots over its life (EL1 plan 1d). The
    /// zone's drive word is the authority; this is the executor's own
    /// record of which one it must give up.
    static DRIVEN_ZONE_SLOT: std::cell::Cell<Option<(carrick_el1_abi::SlotId, u64)>> =
        const { std::cell::Cell::new(None) };
}

/// The EL1 zone slot the calling executor thread drives, if any, with its
/// driver identity.
pub(crate) fn driven_zone_slot() -> Option<(carrick_el1_abi::SlotId, u64)> {
    DRIVEN_ZONE_SLOT.with(std::cell::Cell::get)
}

/// The zone's driver identity of an executor (never 0, which means none).
pub(crate) fn zone_driver(executor: ExecutorId) -> u64 {
    zone_slot_driver(executor).raw()
}

/// [`zone_driver`] as the shared stopped-slot publication's typed input.
pub(crate) fn zone_slot_driver(
    executor: ExecutorId,
) -> carrick_kernel::dispatch::carrier_loop::ZoneSlotDriver {
    carrick_kernel::dispatch::carrier_loop::ZoneSlotDriver::new(
        std::num::NonZeroU64::MIN.saturating_add(u64::from(executor.raw())),
    )
}

/// Prepare the driver handoff before atomic CPU/driver publication: a slot it drove
/// before and left (its lease went with the task it unloaded) is vacated,
/// unless another executor took it over, so nothing waits on a vCPU nobody
/// runs.
pub(crate) fn prepare_zone_driver(
    slot: carrick_el1_abi::SlotId,
    driver: u64,
) -> Result<(), TrapError> {
    let previous = DRIVEN_ZONE_SLOT.with(std::cell::Cell::get);
    if let Some((previous, previous_driver)) = previous.filter(|(previous, _)| *previous != slot) {
        if let Err(refused) =
            carrick_kernel::el1_zone::leave_slot(previous, previous_driver, Some(slot))
        {
            return Err(TrapError::Hypervisor(format!(
                "EL1 zone driver {previous_driver} cannot leave {previous:?} for {slot:?}: {refused}"
            )));
        }
    }
    DRIVEN_ZONE_SLOT.with(|cell| cell.set(Some((slot, driver))));
    Ok(())
}

/// The calling executor stops driving any slot: it parks with no guest CPU,
/// or its loop ends. Whatever waits on its slot goes elsewhere.
pub(crate) fn leave_driven_zone_slot() {
    if let Some((slot, driver)) = DRIVEN_ZONE_SLOT.with(std::cell::Cell::get) {
        match carrick_kernel::el1_zone::leave_slot(slot, driver, None) {
            Ok(()) => DRIVEN_ZONE_SLOT.with(|cell| cell.set(None)),
            Err(refused) => fail_zone_slot(format_args!(
                "EL1 zone driver {driver} tried to park off-guest: {refused}"
            )),
        }
    }
}

/// The calling executor enters a blocking inline host wait and lends its
/// guest CPU. Its stopped vCPU may not keep a ring-installed address space
/// for the wait (#1100): that is the same refused custody transition as an
/// off-guest park.
pub(crate) fn step_away_from_driven_zone_slot() {
    if let Some((slot, driver)) = DRIVEN_ZONE_SLOT.with(std::cell::Cell::get)
        && let Err(refused) = carrick_kernel::el1_zone::step_away_from_slot(slot, driver)
    {
        fail_zone_slot(format_args!(
            "EL1 zone driver {driver} tried to step away for a host wait: {refused}"
        ));
    }
}

/// One carrier-fault boundary for a refused zone-slot custody transition.
/// It covers its sites under one budgeted fatal: the `publish_zone_slot`
/// reset, the refused leave in `leave_driven_zone_slot` and (#1100) the
/// refused step-away in `step_away_from_driven_zone_slot` (owner sign-off
/// 2026-10-26 on #231). Removing the refused-leave fatal by shape is #885.
fn fail_zone_slot(message: std::fmt::Arguments<'_>) -> ! {
    carrick_fatal!("vcpu_loop::el1_zone", "{message}");
}

/// Load and exec attach through one entry-admission decision. Without a
/// published transport, keep the residency host-routable rather than latching
/// ring notifications onto an unusable slot.
fn attach_loaded_affinity_route(
    index: usize,
    attach: impl FnOnce(carrick_sched_core::SlotId) -> bool,
) -> Result<(), TrapError> {
    let Some((zone, slot)) =
        carrick_el1_abi::zone_tables().zip(carrick_sched_core::SlotId::from_index(index))
    else {
        return Ok(());
    };
    if zone.slot(slot).sgi_target() == 0 {
        return Ok(());
    }
    if attach(slot) {
        Ok(())
    } else {
        Err(TrapError::ExecutionResidencyRetired)
    }
}

/// The carrier mechanics of a stopped-slot publication: the reschedule
/// target of the slot's vCPU, and this executor thread's driver handoff.
struct CarrierStoppedSlot<'a, V: Aarch64PersistentCarrier> {
    carrier: &'a V,
    vcpu: V::VcpuIdentity,
}

impl<V: Aarch64PersistentCarrier> carrick_kernel::dispatch::carrier_loop::StoppedSlotBackend
    for CarrierStoppedSlot<'_, V>
{
    type Error = TrapError;

    fn reschedule_target(&mut self) -> Result<u64, TrapError> {
        self.carrier.reschedule_target(self.vcpu)
    }

    fn prepare_driver(
        &mut self,
        slot: carrick_el1_abi::SlotId,
        driver: carrick_kernel::dispatch::carrier_loop::ZoneSlotDriver,
    ) -> Result<(), TrapError> {
        prepare_zone_driver(slot, driver.raw())
    }
}

/// Bind the slot's vCPU for zone kicks, then publish the task just loaded on
/// mailbox `slot` through the shared stopped-slot publication
/// ([`carrick_kernel::dispatch::carrier_loop::publish_stopped_zone_slot`]).
fn publish_zone_slot<V: Aarch64PersistentCarrier>(
    backend: CarrierStoppedSlot<'_, V>,
    slot: usize,
    mm: carrick_kernel::kernel::MmId,
    serial: carrick_kernel::kernel::ThreadSerial,
    bound_cpu: Option<u32>,
    affinity: carrick_sched_core::AffinitySource,
    driver: carrick_kernel::dispatch::carrier_loop::ZoneSlotDriver,
) -> Result<(), TrapError> {
    use carrick_kernel::dispatch::carrier_loop::{
        StoppedSlotLoad, StoppedSlotLoaded, StoppedSlotRefusal, publish_stopped_zone_slot,
    };
    let mut backend = backend;
    backend.carrier.bind_zone_slot_vcpu(slot, backend.vcpu);
    let Some(lane) = carrick_el1_abi::SlotId::from_index(slot) else {
        return Ok(());
    };
    let load = StoppedSlotLoad {
        slot: lane,
        driver,
        mm,
        serial,
        bound_cpu: bound_cpu.map(carrick_hal::GuestCpuId::new),
        affinity,
        // HVF keeps its host-owned root until L7b.8 (#4258 seam).
        residency: None,
    };
    match publish_stopped_zone_slot(load, &mut backend) {
        Ok(StoppedSlotLoaded::Runs) => Ok(()),
        // Only a resident load reads the terminal, and HVF makes none.
        Ok(StoppedSlotLoaded::Terminal) => fail_zone_slot(format_args!(
            "EL1 zone slot {slot} refused a terminal thread its load never made resident"
        )),
        Err(StoppedSlotRefusal::Backend(error)) => Err(error),
        Err(StoppedSlotRefusal::RetainedHome(retention, refusal)) => fail_zone_slot(format_args!(
            "EL1 zone slot {slot} refused to retain home {retention:?}: {refusal:?}"
        )),
        Err(StoppedSlotRefusal::Held(held)) => fail_zone_slot(format_args!(
            "EL1 zone slot {slot} still held threads when a task was loaded on it: \
             {held} loading mm={:#x} serial={} driver={}",
            mm.raw(),
            serial.raw(),
            driver.raw()
        )),
    }
}

#[cfg(test)]
mod persistent_native_member_forward_tests {
    use super::{GuestIdleExit, TrapError, classify_persistent_idle_el0_exit};

    fn zeroed_zone() -> Box<carrick_el1_abi::ZoneTables> {
        let layout = std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>();
        // SAFETY: ZoneTables is valid when all-zero initialized.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<carrick_el1_abi::ZoneTables>();
            assert!(!ptr.is_null(), "zone allocation failed");
            Box::from_raw(ptr)
        }
    }

    /// #4118 P0 #1: an idle persistent AArch64 vCPU that exits EL0 on a
    /// ring-owned member's plain syscall forward returns the typed, counted,
    /// named `GuestIdleExit::NativeMemberForwardUnsupported` outcome rather
    /// than a hypervisor error, while a host-owned unexpected EL0 exit keeps
    /// the hypervisor diagnostic and does not bump the refusal counter.
    #[test]
    fn persistent_idle_el0_syscall_from_native_member_returns_typed_counted_refusal() {
        let zone = zeroed_zone();
        let slot = carrick_el1_abi::SlotId::from_index(0).unwrap();
        let member = zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: 4118,
                serial: 4118,
                mm: 0,
                file_table: 3,
                generation: 1,
                affinity: 1,
                ..Default::default()
            })
            .unwrap();
        assert!(zone.mark_native_owned(member));
        let passes = carrick_sched_core::OwedPasses::new();
        assert!(zone.requeue_preempted(slot, member, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(member));

        let syscall_exit = carrick_aarch64::Aarch64Exit::Syscall {
            frame: carrick_guest_mem::Aarch64SyscallFrame {
                x0: 1,
                x1: 0x4000,
                x2: 2,
                x3: 0,
                x4: 0,
                x5: 0,
                x8: 64,
            },
            resume_pc: 0x4004,
            current_guest_sp: None,
        };
        let outcome = classify_persistent_idle_el0_exit(&zone, slot, syscall_exit)
            .expect("native-owned member forward on persistent idle must return typed outcome, not TrapError::Hypervisor");
        let GuestIdleExit::NativeMemberForwardUnsupported(refusal) = outcome else {
            panic!("expected NativeMemberForwardUnsupported, got {outcome:?}");
        };
        assert_eq!(refusal.lane, "persistent_idle");
        assert_eq!(refusal.slot, slot);
        assert_eq!(refusal.record, zone.record_ref(member));
        assert_eq!(refusal.native, Some(64));
        assert_eq!(
            zone.counters
                .native_member_forward_refusals
                .load(std::sync::atomic::Ordering::Acquire),
            1,
            "per-carrier zone refusal counter must increment by exactly 1"
        );
        assert!(
            matches!(
                zone.record(member).claim(),
                carrick_sched_core::Claim::OnCpu { .. }
            ),
            "refusal must not transfer the native-owned member out of its slot claim"
        );

        // Negative control: a host-owned record keeps TrapError::Hypervisor and
        // never increments the native-member refusal counter.
        let host_zone = zeroed_zone();
        host_zone.publish_slot(slot, 7, Some(0), 1, &passes);
        let host_rec = host_zone
            .alloc_record(carrick_sched_core::ThreadIdentity {
                tid: 4119,
                serial: 4119,
                mm: 0,
                file_table: 3,
                generation: 1,
                affinity: 1,
                ..Default::default()
            })
            .unwrap();
        assert!(
            host_zone
                .requeue_preempted(slot, host_rec, &passes)
                .is_queued()
        );
        assert_eq!(host_zone.switch_in(slot, &passes), Some(host_rec));
        let err = classify_persistent_idle_el0_exit(
            &host_zone,
            slot,
            carrick_aarch64::Aarch64Exit::Syscall {
                frame: carrick_guest_mem::Aarch64SyscallFrame {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                    x4: 0,
                    x5: 0,
                    x8: 64,
                },
                resume_pc: 0x4004,
                current_guest_sp: None,
            },
        )
        .expect_err("host-owned unexpected idle EL0 exit must stay TrapError::Hypervisor");
        assert!(matches!(err, TrapError::Hypervisor(_)));
        assert_eq!(
            host_zone
                .counters
                .native_member_forward_refusals
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "host-owned idle EL0 exit must not increment native-member refusal counter"
        );
    }

    /// #4118 round-2 P0 #3: production-entry witness driving
    /// `HvpatchPersistentExecutor::wait_in_guest` directly (not only the
    /// helper `classify_persistent_idle_el0_exit`), proving that deleting the
    /// `classify_persistent_idle_el0_exit` call in `wait_in_guest` breaks the
    /// native-owned member forward refusal while host-owned unexpected EL0
    /// exits still return `TrapError::Hypervisor`.
    #[test]
    fn serial_host_wait_in_guest_classifies_native_member_syscall_and_preserves_host_error() {
        use super::{HvpatchPersistentExecutor, PersistentExecutor};
        use crate::vcpu_loop::executor::ExecutorId;
        use carrick_aarch64::persistent::{
            Aarch64CarrierMetadata, Aarch64ExecutorFactory, Aarch64NativeService,
            Aarch64PersistentCarrier,
        };
        use carrick_aarch64::stage1_authority::Stage1Authority;
        use carrick_aarch64::task_only::{
            Aarch64TaskOnlyCarrier, Aarch64TaskOnlyEngineState, CarrierTaskIdentity,
            ExecutorAllocationCounts, TaskOnlySeal,
        };
        use carrick_aarch64::vmm::{Aarch64Exit, Aarch64Vcpu, Aarch64VcpuSnapshot, Aarch64Vmm};
        use carrick_aarch64::{Aarch64EngineCore, Aarch64TaskEngineState};
        use carrick_guest_mem::{Gpa, LegacyProtectionRead, MemoryError, UserMemoryAuthority};
        use carrick_hal::retained_metadata::{
            RetainedMetadataBacking, RetainedMetadataExtent, RetainedMetadataMapper,
        };
        use carrick_hal::{
            ForkRamStrategy, GuestEntryRegs, GuestVmBackend, HostAliasBacking, MemPerms, Reg,
            SysReg, VcpuKick, VcpuRegistry,
        };
        use carrick_mem::memory::AddressSpace;
        use std::sync::Arc;

        #[derive(Clone)]
        struct TestKick;
        impl VcpuKick for TestKick {
            fn kick(&self) {}
        }

        struct TestVcpu {
            slot: usize,
        }
        impl Aarch64Vcpu for TestVcpu {
            fn get_reg(&self, _: Reg) -> Result<u64, TrapError> {
                unreachable!("wait_in_guest does not read GPRs")
            }
            fn set_reg(&mut self, _: Reg, _: u64) -> Result<(), TrapError> {
                unreachable!("wait_in_guest does not write GPRs")
            }
            fn get_sys_reg(&self, _: SysReg) -> Result<u64, TrapError> {
                unreachable!("wait_in_guest does not read sysregs")
            }
            fn set_sys_reg(&mut self, _: SysReg, _: u64) -> Result<(), TrapError> {
                unreachable!("wait_in_guest does not write sysregs")
            }
            fn get_vreg(&self, _: u32) -> Result<u128, TrapError> {
                unreachable!()
            }
            fn set_vreg(&mut self, _: u32, _: u128) -> Result<(), TrapError> {
                unreachable!()
            }
            fn get_fpcr(&self) -> Result<u64, TrapError> {
                unreachable!()
            }
            fn set_fpcr(&mut self, _: u64) -> Result<(), TrapError> {
                unreachable!()
            }
            fn get_fpsr(&self) -> Result<u64, TrapError> {
                unreachable!()
            }
            fn set_fpsr(&mut self, _: u64) -> Result<(), TrapError> {
                unreachable!()
            }
            fn get_esr_el1(&self) -> Result<u64, TrapError> {
                unreachable!()
            }
            fn get_far_el1(&self) -> Result<u64, TrapError> {
                unreachable!()
            }
            fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
                unreachable!()
            }
            fn restore(&mut self, _: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
                unreachable!()
            }
            fn run(&mut self) -> Result<Aarch64Exit, TrapError> {
                unreachable!()
            }
            fn kick(&self) -> Result<(), TrapError> {
                Ok(())
            }
        }

        #[derive(Debug)]
        struct TestService;
        impl Aarch64NativeService for TestService {
            fn request(&self) -> carrick_core_abi::service::ServiceRequest {
                unreachable!()
            }
            fn slot(&self) -> carrick_sched_core::SlotId {
                unreachable!()
            }
            fn acknowledge_work(
                self,
                _: carrick_core_abi::service::CarrierWorkReply,
            ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
                unreachable!()
            }
            fn prepare_exec(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
                unreachable!()
            }
            fn serve_host_file(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
                unreachable!()
            }
            fn serve_entropy(
                self,
                _: impl FnOnce(&mut [u8]) -> bool,
            ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
                unreachable!()
            }
            fn supply(
                self,
                _: for<'z> fn(
                    &'z carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
                    carrick_sched_core::Waker,
                    carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                        'z,
                        carrick_el1_abi::Aarch64ParkedContext,
                    >,
                ),
            ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
                unreachable!()
            }
        }

        struct TestRootProof;
        // SAFETY: never constructed in this witness.
        unsafe impl carrick_core::mm::retirement::TerminalRootProof for TestRootProof {
            fn base(&self) -> u64 {
                0
            }
            fn size(&self) -> u64 {
                0
            }
        }

        struct TestPin;
        // SAFETY: never constructed in this witness.
        unsafe impl carrick_el1_abi::PinnedMetadataExtent for TestPin {
            fn extent(&self) -> carrick_el1_abi::MetadataExtent {
                unreachable!()
            }
            fn host_base(&self) -> core::ptr::NonNull<u8> {
                unreachable!()
            }
        }
        struct TestExtent;
        impl RetainedMetadataExtent for TestExtent {
            type Pin = TestPin;
            fn pin(&self) -> Result<TestPin, carrick_el1_abi::MetadataResolutionError> {
                unreachable!()
            }
            fn try_retire(self) -> Result<(), Self> {
                Ok(())
            }
        }
        struct TestMetadata;
        impl RetainedMetadataMapper for TestMetadata {
            type Extent = TestExtent;
            fn region(
                &self,
            ) -> Result<core::ptr::NonNull<u8>, carrick_el1_abi::MetadataResolutionError>
            {
                Err(carrick_el1_abi::MetadataResolutionError::StaleOwner)
            }
            fn map_retained(
                &self,
                _: Arc<dyn RetainedMetadataBacking>,
            ) -> Result<TestExtent, carrick_el1_abi::MetadataResolutionError> {
                Err(carrick_el1_abi::MetadataResolutionError::StaleOwner)
            }
        }
        impl carrick_el1_abi::MetadataExtentResolver for TestMetadata {
            type Pin = TestPin;
            fn pin(
                &self,
                _: carrick_el1_abi::MetadataExtent,
            ) -> Result<TestPin, carrick_el1_abi::MetadataResolutionError> {
                Err(carrick_el1_abi::MetadataResolutionError::StaleOwner)
            }
        }
        impl Aarch64CarrierMetadata for TestMetadata {
            fn carrier_identity(&self) -> core::num::NonZeroU64 {
                core::num::NonZeroU64::MIN
            }
            fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
                None
            }
        }

        #[derive(Clone)]
        struct TestFactory;
        impl Aarch64ExecutorFactory<TestIdleCarrier> for TestFactory {
            type MetadataAccess = TestMetadata;
            fn create_executor_parts(&self) -> Result<(TestIdleCarrier, TestVcpu), TrapError> {
                unreachable!()
            }
            fn reservation_metadata_access(&self) -> Option<TestMetadata> {
                None
            }
        }

        struct TestIdleCarrier {
            slot: carrick_el1_abi::SlotId,
            native_nr: u64,
            switch_record: Option<carrick_el1_abi::RecordId>,
            /// Stop with the `Kicked` exit `run_idle_entry` surfaces at an
            /// EL0 boundary EL1 requested, instead of the syscall.
            kicked: bool,
        }
        impl GuestVmBackend for TestIdleCarrier {
            fn host_ptr(&self, _: u64, _: usize) -> Option<*mut u8> {
                None
            }
            fn write_gpa(&self, _: u64, _: &[u8]) -> Result<(), TrapError> {
                unreachable!()
            }
            fn fork_ram_strategy(&self) -> ForkRamStrategy {
                unreachable!()
            }
        }
        impl Aarch64Vmm for TestIdleCarrier {
            type Vcpu = TestVcpu;
            type AnonymousDiscard = ();
            type KickHandle = TestKick;
            type SiblingBuilder = ();
            type ProcessBuilder = ();
            fn carrier_maintenance_root(
                &self,
            ) -> Result<carrick_mem::memory::CarrierMaintenanceRoot, TrapError> {
                Ok(carrick_mem::memory::CarrierMaintenanceRoot::new(Gpa::new(
                    carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE,
                )))
            }
            fn publish_user_executable(
                &self,
                _: u64,
                _: u64,
            ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
                unreachable!()
            }
            fn map_stage2(
                &mut self,
                _: u64,
                _: *mut u8,
                _: u64,
                _: MemPerms,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn read_gpa(&self, _: u64, _: usize) -> Result<Vec<u8>, TrapError> {
                unreachable!()
            }
            fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
                None
            }
            fn translated_read(&self, _: u64, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
                unreachable!()
            }
            fn translated_write(&mut self, _: u64, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                unreachable!()
            }
            fn set_no_access(&mut self, _: u64, _: usize, _: bool) {
                unreachable!()
            }
            fn zero_backing(&mut self, _: u64, _: usize) -> Result<(), MemoryError> {
                unreachable!()
            }
            fn add_alias(
                &mut self,
                _: u64,
                _: u64,
                _: u64,
                _: &[u8],
                _: HostAliasBacking,
            ) -> Result<(u64, bool), TrapError> {
                unreachable!()
            }
            fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
                unreachable!()
            }
            fn execve_rebuild(
                &mut self,
                _: &mut Self::Vcpu,
                _: &AddressSpace,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn kick_handle(&self) -> Self::KickHandle {
                TestKick
            }
            fn build_sibling_builder(
                &self,
                _: &Self::Vcpu,
                _: GuestEntryRegs,
            ) -> Result<Self::SiblingBuilder, TrapError> {
                unreachable!()
            }
            fn materialize_sibling(
                _: Self::SiblingBuilder,
            ) -> Result<(Self, Self::Vcpu), TrapError> {
                unreachable!()
            }
            fn set_guest_sp(&self, _: &Self::Vcpu, _: u64) -> Result<(), TrapError> {
                unreachable!()
            }
            fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
                unreachable!()
            }
            fn prepare_owner_frame_grant(
                &self,
                _: carrick_aarch64::user_transfer::TransferTarget,
                _: carrick_el1_abi::PortalGrantWindow,
            ) -> Result<carrick_aarch64::user_transfer::TransferPreparation, TrapError>
            {
                Ok(carrick_aarch64::user_transfer::TransferPreparation::Declined)
            }
        }
        // SAFETY: unit-test carrier holds only plain copyable data and never
        // crosses threads or owns any vCPU/raw pointer.
        unsafe impl Aarch64TaskOnlyCarrier for TestIdleCarrier {
            type CarrierTaskStateDirectory = ();
            type ChildKernelBinding = ();
            type ThreadServices = ();
            type PreparedCarrierTask = ();
            type TaskOnlyBackend = ();
            type ParkedTask = ();
            type TaskRegistration = ();
            type MmAccessAuthority = ();
            type CarrierCustody = ();
            type ParkedAccessKey = ();
            fn sibling_builder_services(_: TaskOnlySeal<Self>, _: &()) {}
            fn process_builder_services(_: TaskOnlySeal<Self>, _: &()) {}
            fn stage_process_builder_with_reservation(
                _: TaskOnlySeal<Self>,
                _: &mut (),
                _: impl FnMut(
                    usize,
                    usize,
                    carrick_hal::FrameEventCapacity,
                )
                    -> Result<carrick_hal::FrameInventoryReservation, TrapError>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn loaded_sibling_builder(&self, _: TaskOnlySeal<Self>) -> Result<(), TrapError> {
                unreachable!()
            }
            fn parked_sibling_builder(_: TaskOnlySeal<Self>, _: &(), _: &()) {}
            fn clear_sibling_builder_cow(_: TaskOnlySeal<Self>, _: &mut ()) {}
            fn prepare_sibling_task(
                _: TaskOnlySeal<Self>,
                _: CarrierTaskIdentity,
                _: (),
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn prepare_shared_process_task(
                _: TaskOnlySeal<Self>,
                _: CarrierTaskIdentity,
                _: u64,
                _: (),
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn prepare_process_task(
                _: TaskOnlySeal<Self>,
                _: CarrierTaskIdentity,
                _: (),
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn commit_task(_: TaskOnlySeal<Self>, _: (), _: Arc<()>) -> Result<(), TrapError> {
                unreachable!()
            }
            fn abort_task(_: TaskOnlySeal<Self>, _: ()) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_custody(_: TaskOnlySeal<Self>, _: &()) -> Result<(), TrapError> {
                unreachable!()
            }
            fn custody_frame_cow_owner_inventory(
                _: TaskOnlySeal<Self>,
                _: &(),
            ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory> {
                unreachable!()
            }
            fn backend_runtime_task(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: Stage1Authority,
                _: UserMemoryAuthority,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_register_foreign_mm(
                _: TaskOnlySeal<Self>,
                _: &mut (),
                _: &(),
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_unregister_foreign_mm(_: TaskOnlySeal<Self>, _: &mut ()) {}
            fn backend_activate(_: TaskOnlySeal<Self>, _: &()) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_take_registration(_: TaskOnlySeal<Self>, _: &mut ()) -> Option<()> {
                None
            }
            fn backend_bind_child_kernel(
                _: TaskOnlySeal<Self>,
                _: &mut (),
                _: (),
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_apply_inventory(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: impl FnOnce(
                    carrick_hal::FrameInventoryCommit<()>,
                )
                    -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_shares_another_process_inventory(_: TaskOnlySeal<Self>, _: &()) -> bool {
                false
            }
            fn backend_prepare_inventory_retirement(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: carrick_hal::FrameInventoryCommit<()>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn backend_apply_inventory_retirement(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: impl FnOnce(
                    carrick_hal::FrameInventoryCommit<()>,
                )
                    -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn parked_mm_access(_: TaskOnlySeal<Self>, _: &()) {}
            fn parked_authorities_match(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: &(),
                _: &Stage1Authority,
                _: &UserMemoryAuthority,
            ) -> bool {
                false
            }
            fn parked_publish_pending_fork_frame_receipts(_: TaskOnlySeal<Self>, _: &mut ()) {}
            fn parked_registration(_: TaskOnlySeal<Self>, _: &()) -> Option<&()> {
                None
            }
            fn parked_registration_mut(_: TaskOnlySeal<Self>, _: &mut ()) -> &mut Option<()> {
                unreachable!()
            }
            fn registration_shares_another_process_inventory(
                _: TaskOnlySeal<Self>,
                _: &(),
            ) -> bool {
                false
            }
            fn registration_prepare_inventory_retirement(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: carrick_hal::FrameInventoryCommit<()>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn registration_apply_inventory_retirement(
                _: TaskOnlySeal<Self>,
                _: &(),
                _: impl FnOnce(
                    carrick_hal::FrameInventoryCommit<()>,
                )
                    -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn registration_cleanup(_: TaskOnlySeal<Self>, _: ()) -> Result<(), TrapError> {
                unreachable!()
            }
            fn swap_live_task(&mut self, _: TaskOnlySeal<Self>, _: &mut ()) {}
            fn publish_task_live_vcpu(&self, _: TaskOnlySeal<Self>) {}
            fn clear_task_live_vcpu(&self, _: TaskOnlySeal<Self>) {}
            fn live_task_mm_access(&self, _: TaskOnlySeal<Self>) {}
            fn live_task_authorities_match(
                &self,
                _: TaskOnlySeal<Self>,
                _: &(),
                _: &Stage1Authority,
                _: &UserMemoryAuthority,
            ) -> bool {
                false
            }
            fn current_thread_executor_allocations(
                _: TaskOnlySeal<Self>,
            ) -> ExecutorAllocationCounts {
                ExecutorAllocationCounts {
                    vcpu_creates: 0,
                    mailbox_claims: 0,
                }
            }
        }

        impl Aarch64PersistentCarrier for TestIdleCarrier {
            type ExecutorFactoryAuthority = TestFactory;
            type NativeService = TestService;
            type MmRootRetirementProof = TestRootProof;
            type OwnerToken = u32;
            type VcpuIdentity = u64;
            const THREAD_EXECUTORS: carrick_el1_abi::ThreadExecutors =
                carrick_el1_abi::ThreadExecutors::RingScheduled;
            fn persistent_executor_factory_authority(
                _: &mut Aarch64EngineCore<Self>,
            ) -> Result<TestFactory, TrapError> {
                unreachable!()
            }
            fn persistent_vcpu_identity(_: &TestVcpu) -> u64 {
                1
            }
            fn current_owner_token() -> u32 {
                1
            }
            fn hardware_kick_vcpu_id(vcpu: u64) -> u64 {
                vcpu
            }
            fn hardware_kick_owner_id(owner: u32) -> u32 {
                owner
            }
            fn persistent_hardware_kick(_: &Aarch64EngineCore<Self>) -> (TestKick, u64, u32) {
                (TestKick, 1, 1)
            }
            fn persistent_vcpu_hardware_kick(_: &TestVcpu) -> (TestKick, u64, u32) {
                (TestKick, 1, 1)
            }
            fn leased_mailbox_slot(_: &Aarch64EngineCore<Self>) -> Option<usize> {
                None
            }
            fn worker_mailbox_slot(vcpu: &TestVcpu) -> Option<usize> {
                Some(vcpu.slot)
            }
            fn bind_zone_slot_vcpu(&self, _: usize, _: u64) {}
            fn reschedule_target(&self, _: u64) -> Result<u64, TrapError> {
                Ok(0)
            }
            fn carrier_maintenance_ttbr(&self) -> Result<u64, TrapError> {
                Ok(carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE)
            }
            fn audit_persistent_executor_idle(&self) -> Result<(), TrapError> {
                Ok(())
            }
            fn destroy_worker_vcpu(&mut self, _: &mut TestVcpu) {}
            fn invalidate_worker_asid(
                &mut self,
                _: &mut TestVcpu,
                _: u16,
            ) -> Result<(), TrapError> {
                Ok(())
            }
            fn invalidate_loaded_asid(
                _: &mut Aarch64EngineCore<Self>,
                _: u16,
            ) -> Result<(), TrapError> {
                Ok(())
            }
            fn run_worker_idle_entry(
                &mut self,
                _: &mut TestVcpu,
                _frame_va: u64,
            ) -> Result<Aarch64Exit, TrapError> {
                // Model a runnable record arriving while the idle vCPU is in
                // the guest, EL1 switching it in onto this slot, and EL0
                // exiting on `svc #0`.
                let zone = carrick_el1_abi::zone_tables().expect("published zone");
                let passes = carrick_sched_core::OwedPasses::new();
                if let Some(record) = self.switch_record {
                    assert!(
                        zone.requeue_preempted(self.slot, record, &passes)
                            .is_queued()
                    );
                    let switched = zone.switch_in(self.slot, &passes);
                    assert_eq!(switched, Some(record));
                }
                if self.kicked {
                    return Ok(Aarch64Exit::Kicked);
                }
                Ok(Aarch64Exit::Syscall {
                    frame: carrick_guest_mem::Aarch64SyscallFrame {
                        x0: 1,
                        x1: 0x4000,
                        x2: 2,
                        x3: 0,
                        x4: 0,
                        x5: 0,
                        x8: self.native_nr,
                    },
                    resume_pc: 0x4004,
                    current_guest_sp: None,
                })
            }
            fn take_worker_native_service(
                &self,
                _: carrick_guest_arch::SlotId,
            ) -> Result<Option<TestService>, TrapError> {
                Ok(None)
            }
            fn retire_terminal_resident_vcpu_root(
                &self,
                _: &mut TestVcpu,
            ) -> Result<(), TrapError> {
                Ok(())
            }
            fn retire_idle_root_exit_vcpu_root(
                &mut self,
                _: &mut TestVcpu,
            ) -> Result<(), TrapError> {
                Ok(())
            }
            fn split_initial_task_engine(
                _: Aarch64EngineCore<Self>,
            ) -> (Aarch64TaskEngineState<Self>, TestVcpu) {
                unreachable!()
            }
            fn attach_task_engine(
                _: Aarch64TaskEngineState<Self>,
                _: &mut Self,
                _: TestVcpu,
            ) -> Aarch64EngineCore<Self> {
                unreachable!()
            }
            fn detach_task_engine(
                _: Aarch64EngineCore<Self>,
                _: &mut Self,
            ) -> (Aarch64TaskEngineState<Self>, TestVcpu) {
                unreachable!()
            }
            fn retire_detached_task_engine(
                _: &mut Aarch64TaskEngineState<Self>,
            ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError> {
                unreachable!()
            }
            fn retire_detached_task_engine_with_root_proof(
                _: &mut Aarch64TaskEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<(carrick_hal::FrameInventoryCommit<()>, TestRootProof), TrapError>
            {
                unreachable!()
            }
            fn retire_detached_task_shared_root_with_proof(
                _: &mut Aarch64TaskEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<TestRootProof, TrapError> {
                unreachable!()
            }
            fn settle_detached_task_engine_declined_remainders(
                _: &mut Aarch64TaskEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn retire_detached_exec_predecessor(
                _: &mut Aarch64TaskEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn retire_detached_exec_predecessor_with_root_proof(
                _: &mut Aarch64TaskEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<TestRootProof, TrapError> {
                unreachable!()
            }
            fn cancel_dormant_task_engine(
                _: &mut Aarch64TaskEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn retire_detached_task_only_engine(
                _: &Aarch64TaskOnlyEngineState<Self>,
            ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError> {
                unreachable!()
            }
            fn retire_detached_task_only_engine_with_root_proof(
                _: &Aarch64TaskOnlyEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<(carrick_hal::FrameInventoryCommit<()>, TestRootProof), TrapError>
            {
                unreachable!()
            }
            fn retire_detached_task_only_shared_root_with_proof(
                _: &Aarch64TaskOnlyEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<TestRootProof, TrapError> {
                unreachable!()
            }
            fn retire_detached_task_only_shared_rootless_capacity(
                _: &Aarch64TaskOnlyEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn settle_detached_task_only_engine_declined_remainders(
                _: &Aarch64TaskOnlyEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn retire_detached_task_only_exec_predecessor(
                _: &Aarch64TaskOnlyEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
            fn retire_detached_task_only_exec_predecessor_with_root_proof(
                _: &Aarch64TaskOnlyEngineState<Self>,
                _: u64,
                _: u64,
            ) -> Result<TestRootProof, TrapError> {
                unreachable!()
            }
            fn cancel_dormant_task_only_engine(
                _: &Aarch64TaskOnlyEngineState<Self>,
            ) -> Result<(), TrapError> {
                unreachable!()
            }
        }

        let slot = carrick_el1_abi::SlotId::from_index(0).unwrap();
        let make_executor_with = |switch_record: Option<carrick_el1_abi::RecordId>,
                                  native_nr,
                                  kicked: bool| {
            let mut executor = HvpatchPersistentExecutor::new_unloaded(
                ExecutorId::for_transitional_thread(carrick_hal::ThreadId::synthetic_for_tests(1))
                    .unwrap(),
                None,
                TestIdleCarrier {
                    slot,
                    native_nr,
                    switch_record,
                    kicked,
                },
                TestVcpu { slot: 0 },
                1,
                1,
            );
            executor.note_bound_cpu(Some(0));
            executor
        };
        let make_executor = |switch_record: Option<carrick_el1_abi::RecordId>, native_nr| {
            make_executor_with(switch_record, native_nr, false)
        };

        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _guest_sched = carrick_kernel::el1_zone::GuestSchedulerScope::enable(true);

        // 1. Native-owned member syscall through production `wait_in_guest`.
        {
            let region = carrick_test_support::TestEl1Region::zeroed();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
            let space = zone.spaces.publish_closed(4, 0x10000, 0x10000).unwrap();
            zone.spaces.open(space);
            let member = zone
                .alloc_record(carrick_sched_core::ThreadIdentity {
                    tid: 4118,
                    serial: 4118,
                    mm: 4,
                    file_table: 3,
                    generation: 1,
                    affinity: 1,
                    ..Default::default()
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));

            let mut executor = make_executor(Some(member), 64);
            let outcome = executor
                .wait_in_guest()
                .expect("wait_in_guest must classify native-owned EL0 forward as typed outcome");
            let GuestIdleExit::NativeMemberForwardUnsupported(refusal) = outcome else {
                panic!("expected NativeMemberForwardUnsupported, got {outcome:?}");
            };
            assert_eq!(refusal.lane, "persistent_idle");
            assert_eq!(refusal.slot, slot);
            assert_eq!(refusal.record, zone.record_ref(member));
            assert_eq!(refusal.native, Some(64));
            assert_eq!(
                zone.counters
                    .native_member_forward_refusals
                    .load(std::sync::atomic::Ordering::Acquire),
                1,
                "production wait_in_guest must increment per-zone refusal counter once"
            );
        }

        // 2. Host-owned / non-native unexpected EL0 exit through production
        //    `wait_in_guest` must still return TrapError::Hypervisor without
        //    bumping the native-member refusal counter.
        {
            let region = carrick_test_support::TestEl1Region::zeroed();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");

            let mut executor = make_executor(None, 64);
            let err = executor
                .wait_in_guest()
                .expect_err("non-native unexpected idle EL0 exit must stay TrapError::Hypervisor");
            assert!(matches!(err, TrapError::Hypervisor(_)));
            assert_eq!(
                zone.counters
                    .native_member_forward_refusals
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
        }

        // 3. #4118 P1-2: a ring-owned member switched in on the idle vCPU
        //    stops with `Kicked` at an EL0 boundary EL1 requested (the exit
        //    `run_idle_entry` surfaces when `owe_idle_el0_kick` declines).
        //    Production `wait_in_guest` returns the typed, counted refusal,
        //    never the untyped `TrapError::Hypervisor`, and leaves the member
        //    OnCpu on its slot.
        {
            let region = carrick_test_support::TestEl1Region::zeroed();
            let _published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().expect("published EL1 zone");
            let space = zone.spaces.publish_closed(4, 0x10000, 0x10000).unwrap();
            zone.spaces.open(space);
            let member = zone
                .alloc_record(carrick_sched_core::ThreadIdentity {
                    tid: 4120,
                    serial: 41_180,
                    mm: 4,
                    file_table: 3,
                    generation: 0,
                    affinity: 1,
                    ..Default::default()
                })
                .unwrap();
            assert!(zone.mark_native_owned(member));

            let mut executor = make_executor_with(Some(member), 64, true);
            let outcome = executor
                .wait_in_guest()
                .expect("a native-owned member's Kicked idle stop must be a typed outcome");
            let GuestIdleExit::NativeMemberForwardUnsupported(refusal) = outcome else {
                panic!("expected NativeMemberForwardUnsupported, got {outcome:?}");
            };
            assert_eq!(refusal.lane, "persistent_idle");
            assert_eq!(refusal.slot, slot);
            assert_eq!(refusal.record, zone.record_ref(member));
            assert_eq!(refusal.native, None, "a Kicked stop names no syscall");
            assert_eq!(
                zone.counters
                    .native_member_forward_refusals
                    .load(std::sync::atomic::Ordering::Acquire),
                1,
                "the Kicked refusal is counted exactly once"
            );
            assert!(matches!(
                zone.record(member).claim(),
                carrick_sched_core::Claim::OnCpu { slot: owner, .. } if owner == slot
            ));
        }
    }
}
