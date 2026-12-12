//! Task-only engine state: an AArch64 task's backend authority while no
//! executor (vCPU, mailbox, host thread) holds it.
//!
//! A host-born thread (`clone(CLONE_THREAD)`, a host-managed fork child) is
//! materialized here without a vCPU, parked, and loaded onto whichever pool
//! executor adopts it (`attach_task_only_engine`), then parked again when that
//! executor lets it go (`detach_task_only_engine`). The logic is ISA-mechanic
//! free and carrier neutral; the carrier supplies its task rows, parked task
//! halves and registrations through [`Aarch64TaskOnlyCarrier`].
//!
//! HVF is the only instance today (#3368 S3-P1). The soft AArch64 carrier joins
//! in S3-P2.

use std::sync::Arc;

use carrick_guest_mem::UserMemoryAuthority;
use carrick_hal::TrapError;

use crate::engine::{
    Aarch64EngineCore, Aarch64ProcessSpec, Aarch64SiblingSpec, Aarch64TaskEngineState,
    Aarch64TaskRuntimeProjection,
};
use crate::stage1_authority::Stage1Authority;
use crate::vmm::{Aarch64VcpuSnapshot, Aarch64Vmm};

/// The identity of one carrier task row. Plain data: the carrier keys its
/// directory rows on it, and the runtime builds it from the task's kernel
/// identity before it materializes the task.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CarrierTaskIdentity {
    pub task_serial: u64,
    pub thread_serial: u64,
    pub execution_generation: u64,
    pub linux_pid: i32,
    pub linux_tid: i32,
    pub asid: u16,
}

/// Per-host-thread counts of executor-local allocations (vCPU creations,
/// mailbox slot claims). A task-only materializer must leave both unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutorAllocationCounts {
    pub vcpu_creates: u64,
    pub mailbox_claims: u64,
}

/// The proof that a carrier method is being called by this module.
///
/// Every [`Aarch64TaskOnlyCarrier`] method takes one. Only `task_only` can
/// construct it, so no other crate can drive a carrier's task rows, parked
/// tasks or registrations around the invariants this module keeps (the
/// projection checks, the parked-slot order, the registration's cleanup).
///
/// The seal names its carrier, so a seal minted for one carrier's methods can
/// never be passed to another's.
///
/// ```compile_fail,E0423
/// let _ = carrick_aarch64::task_only::TaskOnlySeal::<()>(core::marker::PhantomData);
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::task_only::TaskOnlySeal;
/// fn wants_b(_: TaskOnlySeal<u8>) {}
/// fn has_a(seal: TaskOnlySeal<u16>) { wants_b(seal) }
/// ```
pub struct TaskOnlySeal<V>(std::marker::PhantomData<fn() -> V>);

fn seal<V>() -> TaskOnlySeal<V> {
    TaskOnlySeal(std::marker::PhantomData)
}

/// The carrier half of task-only engine state.
///
/// # Safety
///
/// [`Aarch64TaskOnlyEngineState`] is `Send` for every implementor. An
/// implementor promises that its task-only types (`TaskOnlyBackend`,
/// `ParkedTask`, `TaskRegistration`, `ThreadServices`, `CarrierCustody`,
/// `MmAccessAuthority`), including everything they own transitively, may be
/// moved to, used on and dropped on any host thread:
///
/// - none owns a vCPU, a mailbox binding or claim, or the VM's owner, and none
///   records a host-thread identity that a later use on another thread would
///   contradict;
/// - shared handles they hold (a cloneable VM service handle, a live-vCPU kick
///   slot) are themselves safe to use from any thread, and confer no executor
///   ownership;
/// - raw pointers they hold name mapping metadata whose pointees the task's
///   registration keeps alive for as long as the task exists.
pub unsafe trait Aarch64TaskOnlyCarrier: Aarch64Vmm<SiblingBuilder: Clone> {
    /// The directory that owns committed carrier task rows.
    type CarrierTaskStateDirectory: Send + Sync;
    /// The token binding a child task to its EL1 kernel.
    type ChildKernelBinding;
    /// Carrier service handles, with no vCPU, mailbox claim or pthread
    /// identity, from which a sibling builder is rebuilt for a parked task.
    type ThreadServices;
    /// A carrier task row staged but not yet committed to the directory.
    type PreparedCarrierTask;
    /// A committed carrier task row with no executor.
    type TaskOnlyBackend;
    /// The task half of a live VM, parked while no executor holds the task.
    type ParkedTask;
    /// The registration an activated parked task carries.
    type TaskRegistration;
    /// The exact MM access authority a task names.
    type MmAccessAuthority;
    /// The carrier VM custody a committed task row retains.
    type CarrierCustody;
    /// The key [`Aarch64TaskOnlyEngineState::with_parked_task`] requires: only
    /// the carrier can construct it, so only the carrier's own retirement
    /// helpers reach a parked task in place.
    type ParkedAccessKey;

    // ── Builders ────────────────────────────────────────────────────────────

    fn sibling_builder_services(
        _seal: TaskOnlySeal<Self>,
        builder: &Self::SiblingBuilder,
    ) -> Self::ThreadServices;
    fn process_builder_services(
        _seal: TaskOnlySeal<Self>,
        builder: &Self::ProcessBuilder,
    ) -> Self::ThreadServices;
    fn stage_process_builder_with_reservation(
        _seal: TaskOnlySeal<Self>,
        builder: &mut Self::ProcessBuilder,
        reserve: impl FnMut(
            usize,
            usize,
            carrick_hal::FrameEventCapacity,
        ) -> Result<carrick_hal::FrameInventoryReservation, TrapError>,
    ) -> Result<(), TrapError>;
    /// A sibling builder for the task currently loaded on this VM.
    fn loaded_sibling_builder(
        &self,
        _seal: TaskOnlySeal<Self>,
    ) -> Result<Self::SiblingBuilder, TrapError>;
    /// A sibling builder for a parked task.
    fn parked_sibling_builder(
        _seal: TaskOnlySeal<Self>,
        services: &Self::ThreadServices,
        parked: &Self::ParkedTask,
    ) -> Self::SiblingBuilder;
    /// Drop the builder's COW authority and identity: a birth template must
    /// not carry the parent's.
    fn clear_sibling_builder_cow(_seal: TaskOnlySeal<Self>, builder: &mut Self::SiblingBuilder);

    // ── Carrier task rows ───────────────────────────────────────────────────

    fn prepare_sibling_task(
        _seal: TaskOnlySeal<Self>,
        identity: CarrierTaskIdentity,
        builder: Self::SiblingBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn prepare_shared_process_task(
        _seal: TaskOnlySeal<Self>,
        identity: CarrierTaskIdentity,
        shared_kernel_mm: u64,
        builder: Self::SiblingBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn prepare_process_task(
        _seal: TaskOnlySeal<Self>,
        identity: CarrierTaskIdentity,
        builder: Self::ProcessBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn commit_task(
        _seal: TaskOnlySeal<Self>,
        prepared: Self::PreparedCarrierTask,
        directory: Arc<Self::CarrierTaskStateDirectory>,
    ) -> Result<Self::TaskOnlyBackend, TrapError>;
    fn abort_task(
        _seal: TaskOnlySeal<Self>,
        prepared: Self::PreparedCarrierTask,
    ) -> Result<(), TrapError>;

    // ── A committed row (no executor) ───────────────────────────────────────

    fn backend_custody(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
    ) -> Result<Self::CarrierCustody, TrapError>;
    fn custody_frame_cow_owner_inventory(
        _seal: TaskOnlySeal<Self>,
        custody: &Self::CarrierCustody,
    ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory>;
    fn backend_runtime_task(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
        page_tables: Stage1Authority,
        protections: UserMemoryAuthority,
    ) -> Result<Self::ParkedTask, TrapError>;
    fn backend_register_foreign_mm(
        _seal: TaskOnlySeal<Self>,
        backend: &mut Self::TaskOnlyBackend,
        task: &Self::ParkedTask,
    ) -> Result<(), TrapError>;
    fn backend_unregister_foreign_mm(
        _seal: TaskOnlySeal<Self>,
        backend: &mut Self::TaskOnlyBackend,
    );
    fn backend_activate(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
    ) -> Result<(), TrapError>;
    fn backend_take_registration(
        _seal: TaskOnlySeal<Self>,
        backend: &mut Self::TaskOnlyBackend,
    ) -> Option<Self::TaskRegistration>;
    fn backend_bind_child_kernel(
        _seal: TaskOnlySeal<Self>,
        backend: &mut Self::TaskOnlyBackend,
        binding: Self::ChildKernelBinding,
    ) -> Result<(), TrapError>;
    fn backend_apply_inventory(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
    ) -> Result<(), TrapError>;
    fn backend_shares_another_process_inventory(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
    ) -> bool;
    fn backend_prepare_inventory_retirement(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError>;
    fn backend_apply_inventory_retirement(
        _seal: TaskOnlySeal<Self>,
        backend: &Self::TaskOnlyBackend,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
    ) -> Result<(), TrapError>;

    // ── A parked task and its registration ──────────────────────────────────

    fn parked_mm_access(
        _seal: TaskOnlySeal<Self>,
        parked: &Self::ParkedTask,
    ) -> Self::MmAccessAuthority;
    fn parked_authorities_match(
        _seal: TaskOnlySeal<Self>,
        parked: &Self::ParkedTask,
        mm_access: &Self::MmAccessAuthority,
        page_tables: &Stage1Authority,
        protections: &UserMemoryAuthority,
    ) -> bool;
    fn parked_publish_pending_fork_frame_receipts(
        _seal: TaskOnlySeal<Self>,
        parked: &mut Self::ParkedTask,
    );
    fn parked_registration(
        _seal: TaskOnlySeal<Self>,
        parked: &Self::ParkedTask,
    ) -> Option<&Self::TaskRegistration>;
    fn parked_registration_mut(
        _seal: TaskOnlySeal<Self>,
        parked: &mut Self::ParkedTask,
    ) -> &mut Option<Self::TaskRegistration>;

    fn registration_shares_another_process_inventory(
        _seal: TaskOnlySeal<Self>,
        registration: &Self::TaskRegistration,
    ) -> bool;
    fn registration_prepare_inventory_retirement(
        _seal: TaskOnlySeal<Self>,
        registration: &Self::TaskRegistration,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError>;
    fn registration_apply_inventory_retirement(
        _seal: TaskOnlySeal<Self>,
        registration: &Self::TaskRegistration,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
    ) -> Result<(), TrapError>;
    fn registration_cleanup(
        _seal: TaskOnlySeal<Self>,
        registration: Self::TaskRegistration,
    ) -> Result<(), TrapError>;

    // ── The executor's live task half ───────────────────────────────────────

    /// Exchange the executor's live task half with a parked one.
    fn swap_live_task(&mut self, _seal: TaskOnlySeal<Self>, parked: &mut Self::ParkedTask);
    fn publish_task_live_vcpu(&self, _seal: TaskOnlySeal<Self>);
    fn clear_task_live_vcpu(&self, _seal: TaskOnlySeal<Self>);
    fn live_task_mm_access(&self, _seal: TaskOnlySeal<Self>) -> Self::MmAccessAuthority;
    fn live_task_authorities_match(
        &self,
        _seal: TaskOnlySeal<Self>,
        mm_access: &Self::MmAccessAuthority,
        page_tables: &Stage1Authority,
        protections: &UserMemoryAuthority,
    ) -> bool;

    // ── The no-executor-allocation boundary ─────────────────────────────────

    /// This host thread's executor-local allocation counts.
    fn current_thread_executor_allocations(_seal: TaskOnlySeal<Self>) -> ExecutorAllocationCounts;
    /// Count one task-only materialization (a carrier test hook; production
    /// carriers leave it empty).
    fn note_task_only_materialization(_seal: TaskOnlySeal<Self>) {}
}

// ─── Task-only engine state ──────────────────────────────────────────────────

/// A task's backend authority while no executor holds it: the committed carrier
/// row, its parked task half, and the runtime projection an executor takes while
/// it runs the task.
pub struct Aarch64TaskOnlyEngineState<V: Aarch64TaskOnlyCarrier> {
    thread_services: V::ThreadServices,
    backend: V::TaskOnlyBackend,
    snapshot: Aarch64VcpuSnapshot,
    runtime_projection: TaskOnlyRuntimeProjectionSlot,
    parked_task: parking_lot::Mutex<Option<V::ParkedTask>>,
    custody: V::CarrierCustody,
}
// SAFETY: `Aarch64TaskOnlyCarrier`'s `# Safety` section promises every task-only
// type the carrier names carries no vCPU, mailbox binding, VM owner, or
// host-thread identity.
unsafe impl<V: Aarch64TaskOnlyCarrier> Send for Aarch64TaskOnlyEngineState<V> {}

pub struct TaskOnlyRuntimeProjectionSlot {
    projection: parking_lot::Mutex<Option<Aarch64TaskRuntimeProjection>>,
}

impl TaskOnlyRuntimeProjectionSlot {
    pub fn new(projection: Aarch64TaskRuntimeProjection) -> Self {
        Self {
            projection: parking_lot::Mutex::new(Some(projection)),
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.projection.lock().is_none()
    }

    pub fn take(&self) -> Result<Aarch64TaskRuntimeProjection, TrapError> {
        self.projection.lock().take().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch task runtime projection is already loaded".to_owned())
        })
    }

    pub fn put(&self, projection: Aarch64TaskRuntimeProjection) -> Result<(), TrapError> {
        let mut slot = self.projection.lock();
        if slot.is_some() {
            return Err(TrapError::Hypervisor(
                "HVPatch task runtime projection was published twice".to_owned(),
            ));
        }
        *slot = Some(projection);
        Ok(())
    }

    /// Bind runtime lifetime directly under the slot lock. No fork caller can
    /// extract a pair of host authorities as a child policy input.
    pub fn prepare_runtime_task<V: Aarch64TaskOnlyCarrier>(
        &self,
        backend: &V::TaskOnlyBackend,
    ) -> Result<V::ParkedTask, TrapError> {
        let slot = self.projection.lock();
        let projection = slot.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch task runtime projection is loaded".to_owned())
        })?;
        V::backend_runtime_task(
            seal(),
            backend,
            projection.page_tables.clone(),
            projection.protections.clone(),
        )
    }

    pub fn validate_cpu(
        &self,
        cpu: &carrick_hal::threaded::GuestCpuState,
    ) -> Result<(), TrapError> {
        let slot = self.projection.lock();
        let projection = slot.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch task runtime projection is loaded".to_owned())
        })?;
        validate_task_only_runtime_projection(projection, cpu)
    }

    pub fn validate_parked_task<V: Aarch64TaskOnlyCarrier>(
        &self,
        parked: &V::ParkedTask,
    ) -> Result<(), TrapError> {
        let slot = self.projection.lock();
        let projection = slot.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch task runtime projection is loaded".to_owned())
        })?;
        let mm_access = V::parked_mm_access(seal(), parked);
        if !V::parked_authorities_match(
            seal(),
            parked,
            &mm_access,
            &projection.page_tables,
            &projection.protections,
        ) {
            return Err(TrapError::Hypervisor(
                "HVPatch task runtime projection does not match parked task state".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Owned Send recipe. No executor-local handle is retained or allocated.
pub struct Aarch64ThreadBirthTemplate<V: Aarch64TaskOnlyCarrier> {
    spec: V::SiblingBuilder,
    projection: Aarch64TaskRuntimeProjection,
    snapshot: Aarch64VcpuSnapshot,
}
impl<V: Aarch64TaskOnlyCarrier> Aarch64ThreadBirthTemplate<V> {
    pub fn reserve(
        &self,
        identity: CarrierTaskIdentity,
        directory: Arc<V::CarrierTaskStateDirectory>,
    ) -> Result<Aarch64TaskOnlyEngineState<V>, TrapError> {
        let _no_executor_allocation = TaskOnlyNoExecutorAllocationGuard::<V>::capture();
        let spec = self.spec.clone();
        let thread_services = V::sibling_builder_services(seal(), &spec);
        Aarch64PreparedTaskOnlyEngineState::<V> {
            carrier: V::prepare_sibling_task(seal(), identity, spec)?,
            thread_services,
            snapshot: self.snapshot.clone(),
            page_tables: self.projection.page_tables.clone(),
            protections: self.projection.protections.clone(),
            process_asid: self.projection.process_asid,
            _not_send: std::marker::PhantomData,
        }
        .commit(directory)
    }
}

fn build_thread_birth_template<V: Aarch64TaskOnlyCarrier>(
    vm: &V,
    projection: Aarch64TaskRuntimeProjection,
    cpu: &carrick_hal::threaded::GuestCpuState,
) -> Result<Aarch64ThreadBirthTemplate<V>, TrapError> {
    let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = cpu else {
        return Err(TrapError::Hypervisor(
            "thread birth template requires AArch64".into(),
        ));
    };
    let mut spec = vm.loaded_sibling_builder(seal())?;
    V::clear_sibling_builder_cow(seal(), &mut spec);
    let snapshot = Aarch64VcpuSnapshot {
        gprs: cpu.gprs,
        pc: cpu.pc,
        pstate: cpu.pstate,
        sp_el0: cpu.sp_el0,
        sp_el1: 0,
        elr_el1: cpu.elr_el1,
        spsr_el1: cpu.spsr_el1,
        ttbr0: cpu.ttbr0,
        ttbr1: cpu.ttbr1,
        tcr: cpu.tcr,
        sctlr: cpu.sctlr_el1,
        mair: cpu.mair_el1,
        vbar: cpu.vbar_el1,
        cpacr: cpu.cpacr_el1,
        cntkctl_el1: cpu.cntkctl_el1,
        tpidr_el0: cpu.tpidr_el0,
        tpidrro_el0: cpu.tpidrro_el0,
        tpidr_el1: cpu.tpidr_el1,
        contextidr_el1: cpu.contextidr_el1,
        actlr_el1: cpu.actlr_el1,
        vregs: cpu.vregs,
        fpsr: cpu.fpsr,
        fpcr: cpu.fpcr,
    };
    Ok(Aarch64ThreadBirthTemplate {
        spec,
        projection,
        snapshot,
    })
}

pub fn resident_thread_birth_template<V: Aarch64TaskOnlyCarrier>(
    state: &mut Aarch64TaskEngineState<V>,
    cpu: &carrick_hal::threaded::GuestCpuState,
) -> Result<Aarch64ThreadBirthTemplate<V>, TrapError> {
    let projection = state.runtime_projection();
    build_thread_birth_template(state.backend_mut(), projection, cpu)
}

pub fn loaded_engine_thread_birth_template<V: Aarch64TaskOnlyCarrier>(
    engine: &Aarch64EngineCore<V>,
    cpu: &carrick_hal::threaded::GuestCpuState,
) -> Result<Aarch64ThreadBirthTemplate<V>, TrapError> {
    build_thread_birth_template(engine.vm(), engine.runtime_projection(), cpu)
}

impl<V: Aarch64TaskOnlyCarrier> Aarch64TaskOnlyEngineState<V> {
    /// Run `f` on the parked task half in place, under the parked-task lock,
    /// for carrier retirement helpers while no executor holds the task. The
    /// caller gets the task, never the slot: it cannot take, replace or
    /// publish the parked task, which only attach, detach, activation and
    /// drop do.
    pub fn with_parked_task<R>(
        &self,
        _key: V::ParkedAccessKey,
        f: impl FnOnce(Option<&mut V::ParkedTask>) -> R,
    ) -> R {
        let mut parked = self.parked_task.lock();
        f(parked.as_mut())
    }

    pub fn thread_birth_template(&self) -> Result<Aarch64ThreadBirthTemplate<V>, TrapError> {
        let projection = self.runtime_projection.projection.lock();
        let projection = projection
            .as_ref()
            .ok_or_else(|| TrapError::Hypervisor("birth template task is loaded".into()))?;
        let parked = self.parked_task.lock();
        let parked = parked
            .as_ref()
            .ok_or_else(|| TrapError::Hypervisor("birth template task is not active".into()))?;
        Ok(Aarch64ThreadBirthTemplate {
            spec: {
                let mut spec = V::parked_sibling_builder(seal(), &self.thread_services, parked);
                V::clear_sibling_builder_cow(seal(), &mut spec);
                spec
            },
            projection: Aarch64TaskRuntimeProjection {
                page_tables: projection.page_tables.clone(),
                protections: projection.protections.clone(),
                process_asid: projection.process_asid,
            },
            snapshot: self.snapshot.clone(),
        })
    }

    pub fn frame_cow_owner_inventory(&self) -> Arc<dyn carrick_hal::FrameCowOwnerInventory> {
        V::custody_frame_cow_owner_inventory(seal(), &self.custody)
    }

    pub fn preflight_runtime_projection(
        &self,
        cpu: &carrick_hal::threaded::GuestCpuState,
    ) -> Result<(), TrapError> {
        self.runtime_projection.validate_cpu(cpu)?;
        let parked = self.parked_task.lock();
        let parked = parked.as_ref().ok_or_else(|| {
            TrapError::Hypervisor("HVPatch task runtime state is already loaded".to_owned())
        })?;
        self.runtime_projection.validate_parked_task::<V>(parked)?;
        Ok(())
    }

    pub fn initial_cpu_state(
        &self,
        mm_generation: u64,
        asid_generation: u64,
    ) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
        crate::engine::sibling_task_cpu_state(&self.snapshot, mm_generation, asid_generation)
    }

    pub fn apply_inventory(
        &self,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
    ) -> Result<(), TrapError> {
        V::backend_apply_inventory(seal(), &self.backend, apply)
    }

    /// True when this task shares another process's frame-inventory ledger —
    /// a vfork/`CLONE_VM` task — and therefore has no inventory of its own to
    /// retire.
    pub fn shares_another_process_inventory(&self) -> bool {
        if let Some(parked) = self.parked_task.lock().as_ref()
            && let Some(reg) = V::parked_registration(seal(), parked)
        {
            return V::registration_shares_another_process_inventory(seal(), reg);
        }
        V::backend_shares_another_process_inventory(seal(), &self.backend)
    }

    pub fn prepare_inventory_retirement(
        &self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError> {
        if let Some(parked) = self.parked_task.lock().as_ref()
            && let Some(reg) = V::parked_registration(seal(), parked)
        {
            return V::registration_prepare_inventory_retirement(seal(), reg, commit);
        }
        V::backend_prepare_inventory_retirement(seal(), &self.backend, commit)
    }

    pub fn apply_inventory_retirement(
        &self,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
    ) -> Result<(), TrapError> {
        if let Some(parked) = self.parked_task.lock().as_ref()
            && let Some(reg) = V::parked_registration(seal(), parked)
        {
            return V::registration_apply_inventory_retirement(seal(), reg, apply);
        }
        V::backend_apply_inventory_retirement(seal(), &self.backend, apply)
    }

    pub fn bind_child_kernel(&mut self, binding: V::ChildKernelBinding) -> Result<(), TrapError> {
        V::backend_bind_child_kernel(seal(), &mut self.backend, binding)
    }

    pub fn activate_child(&mut self) -> Result<(), TrapError> {
        if self.parked_task.lock().is_some() {
            return Err(TrapError::Hypervisor(
                "HVPatch task runtime state was activated twice".to_owned(),
            ));
        }
        let mut task = self
            .runtime_projection
            .prepare_runtime_task::<V>(&self.backend)?;
        V::backend_register_foreign_mm(seal(), &mut self.backend, &task)?;
        if let Err(error) = V::backend_activate(seal(), &self.backend) {
            V::backend_unregister_foreign_mm(seal(), &mut self.backend);
            return Err(error);
        }
        V::parked_publish_pending_fork_frame_receipts(seal(), &mut task);
        *V::parked_registration_mut(seal(), &mut task) =
            V::backend_take_registration(seal(), &mut self.backend);
        if self.parked_task.lock().replace(task).is_some() {
            carrick_fatal::carrick_fatal!(
                "hvpatch::task_activation",
                "resident parked task already exists during activate_child"
            );
        }
        Ok(())
    }

    pub fn retire(self) -> Result<(), TrapError> {
        // The backend registration owns the exact directory instance/token;
        // cleanup cannot be redirected through a caller-supplied directory.
        drop(self);
        Ok(())
    }
}

impl<V: Aarch64TaskOnlyCarrier> Drop for Aarch64TaskOnlyEngineState<V> {
    fn drop(&mut self) {
        if let Some(mut parked) = self.parked_task.lock().take()
            && let Some(reg) = V::parked_registration_mut(seal(), &mut parked).take()
        {
            V::registration_cleanup(seal(), reg).unwrap_or_else(|error| {
                carrick_fatal::carrick_fatal!(
                    "hvpatch::task_backend_lifecycle",
                    "parked task registration cleanup failed during Drop: error={error}"
                );
            });
        }
    }
}

pub struct Aarch64PreparedTaskOnlyEngineState<V: Aarch64TaskOnlyCarrier> {
    thread_services: V::ThreadServices,
    carrier: V::PreparedCarrierTask,
    snapshot: Aarch64VcpuSnapshot,
    page_tables: Stage1Authority,
    protections: UserMemoryAuthority,
    process_asid: Option<u16>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl<V: Aarch64TaskOnlyCarrier> Aarch64PreparedTaskOnlyEngineState<V> {
    pub fn initial_cpu_state(
        &self,
        mm_generation: u64,
        asid_generation: u64,
    ) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
        crate::engine::sibling_task_cpu_state(&self.snapshot, mm_generation, asid_generation)
    }

    pub fn commit(
        self,
        directory: Arc<V::CarrierTaskStateDirectory>,
    ) -> Result<Aarch64TaskOnlyEngineState<V>, TrapError> {
        let Self {
            carrier,
            thread_services,
            snapshot,
            page_tables,
            protections,
            process_asid,
            _not_send: _,
        } = self;
        let backend = V::commit_task(seal(), carrier, directory)?;
        let custody = V::backend_custody(seal(), &backend)?;
        Ok(Aarch64TaskOnlyEngineState {
            backend,
            thread_services,
            snapshot,
            runtime_projection: TaskOnlyRuntimeProjectionSlot::new(Aarch64TaskRuntimeProjection {
                page_tables,
                protections,
                process_asid,
            }),
            parked_task: parking_lot::Mutex::new(None),
            custody,
        })
    }

    pub fn abort(self) -> Result<(), TrapError> {
        V::abort_task(seal(), self.carrier)
    }
}

/// Fatal on drop if this host thread allocated executor-local state since
/// [`Self::capture`]. The counts are per host thread, so the guard is neither
/// `Send` nor `Sync`: it is dropped on the thread that captured it.
pub struct TaskOnlyNoExecutorAllocationGuard<V: Aarch64TaskOnlyCarrier> {
    counts: ExecutorAllocationCounts,
    _carrier: std::marker::PhantomData<fn() -> V>,
    _thread_affine: std::marker::PhantomData<*const ()>,
}

impl<V: Aarch64TaskOnlyCarrier> TaskOnlyNoExecutorAllocationGuard<V> {
    pub fn capture() -> Self {
        Self {
            counts: V::current_thread_executor_allocations(seal()),
            _carrier: std::marker::PhantomData,
            _thread_affine: std::marker::PhantomData,
        }
    }
}

impl<V: Aarch64TaskOnlyCarrier> Drop for TaskOnlyNoExecutorAllocationGuard<V> {
    fn drop(&mut self) {
        let now = V::current_thread_executor_allocations(seal());
        if self.counts != now {
            carrick_fatal::carrick_fatal!(
                "hvpatch::executor_boundary",
                "task-only materializer allocated executor-local state: vcpu_creates={}/{} mailbox_claims={}/{}",
                self.counts.vcpu_creates,
                now.vcpu_creates,
                self.counts.mailbox_claims,
                now.mailbox_claims
            );
        }
    }
}

pub fn materialize_sibling_without_vcpu<V: Aarch64TaskOnlyCarrier>(
    identity: CarrierTaskIdentity,
    spec: Aarch64SiblingSpec<V>,
) -> Result<Aarch64PreparedTaskOnlyEngineState<V>, TrapError> {
    let _no_executor_allocation = TaskOnlyNoExecutorAllocationGuard::<V>::capture();
    let parts = spec.into_task_only_parts();
    let thread_services = V::sibling_builder_services(seal(), &parts.builder);
    let carrier = V::prepare_sibling_task(seal(), identity, parts.builder)?;
    V::note_task_only_materialization(seal());
    Ok(Aarch64PreparedTaskOnlyEngineState {
        carrier,
        thread_services,
        snapshot: parts.snapshot,
        page_tables: parts.page_tables,
        protections: parts.protections,
        process_asid: parts.process_asid,
        _not_send: std::marker::PhantomData,
    })
}

pub fn materialize_process_without_vcpu<V: Aarch64TaskOnlyCarrier>(
    identity: CarrierTaskIdentity,
    spec: Aarch64ProcessSpec<V>,
) -> Result<Aarch64PreparedTaskOnlyEngineState<V>, TrapError> {
    let _no_executor_allocation = TaskOnlyNoExecutorAllocationGuard::<V>::capture();
    let parts = spec.into_task_only_parts();
    let thread_services = V::process_builder_services(seal(), &parts.builder);
    let carrier = V::prepare_process_task(seal(), identity, parts.builder)?;
    V::note_task_only_materialization(seal());
    Ok(Aarch64PreparedTaskOnlyEngineState {
        carrier,
        thread_services,
        snapshot: parts.snapshot,
        page_tables: parts.page_tables,
        protections: parts.protections,
        process_asid: Some(parts.process_asid),
        _not_send: std::marker::PhantomData,
    })
}

pub fn materialize_process_without_vcpu_with_reservation<V: Aarch64TaskOnlyCarrier>(
    identity: CarrierTaskIdentity,
    spec: Aarch64ProcessSpec<V>,
    reserve: impl FnMut(
        usize,
        usize,
        carrick_hal::FrameEventCapacity,
    ) -> Result<carrick_hal::FrameInventoryReservation, TrapError>,
) -> Result<Aarch64PreparedTaskOnlyEngineState<V>, TrapError> {
    let _no_executor_allocation = TaskOnlyNoExecutorAllocationGuard::<V>::capture();
    let mut parts = spec.into_task_only_parts();
    V::stage_process_builder_with_reservation(seal(), &mut parts.builder, reserve)?;
    let thread_services = V::process_builder_services(seal(), &parts.builder);
    let carrier = V::prepare_process_task(seal(), identity, parts.builder)?;
    V::note_task_only_materialization(seal());
    Ok(Aarch64PreparedTaskOnlyEngineState {
        carrier,
        thread_services,
        snapshot: parts.snapshot,
        page_tables: parts.page_tables,
        protections: parts.protections,
        process_asid: Some(parts.process_asid),
        _not_send: std::marker::PhantomData,
    })
}

pub fn materialize_shared_process_without_vcpu<V: Aarch64TaskOnlyCarrier>(
    identity: CarrierTaskIdentity,
    shared_kernel_mm: u64,
    spec: Aarch64SiblingSpec<V>,
) -> Result<Aarch64PreparedTaskOnlyEngineState<V>, TrapError> {
    let _no_executor_allocation = TaskOnlyNoExecutorAllocationGuard::<V>::capture();
    let parts = spec.into_task_only_parts();
    parts.page_tables.share_with_vfork_child();
    let thread_services = V::sibling_builder_services(seal(), &parts.builder);
    let carrier =
        V::prepare_shared_process_task(seal(), identity, shared_kernel_mm, parts.builder)?;
    V::note_task_only_materialization(seal());
    Ok(Aarch64PreparedTaskOnlyEngineState {
        carrier,
        thread_services,
        snapshot: parts.snapshot,
        page_tables: parts.page_tables,
        protections: parts.protections,
        process_asid: parts.process_asid,
        _not_send: std::marker::PhantomData,
    })
}

pub fn attach_task_only_engine<V: Aarch64TaskOnlyCarrier>(
    state: &Aarch64TaskOnlyEngineState<V>,
    mut executor: V,
    vcpu: V::Vcpu,
    mm_generation: u64,
    asid_generation: u64,
    cpu: &carrick_hal::threaded::GuestCpuState,
) -> Aarch64EngineCore<V> {
    let projection = state.runtime_projection.take().unwrap_or_else(|error| {
        carrick_fatal::carrick_fatal!(
            "hvpatch::runtime_projection",
            "missing runtime projection authority during attach: mm_generation={mm_generation} asid_generation={asid_generation} error={error}"
        );
    });
    if let Err(error) = validate_task_only_runtime_projection(&projection, cpu) {
        carrick_fatal::carrick_fatal!(
            "hvpatch::runtime_projection",
            "runtime projection validation failed during attach: mm_generation={mm_generation} asid_generation={asid_generation} error={error}"
        );
    }
    let mut parked = state.parked_task.lock().take().unwrap_or_else(|| {
        carrick_fatal::carrick_fatal!(
            "hvpatch::task_activation",
            "parked task state missing during task-only engine attach: mm_generation={mm_generation} asid_generation={asid_generation}"
        );
    });
    let expected_mm_access = V::parked_mm_access(seal(), &parked);
    executor.swap_live_task(seal(), &mut parked);
    executor.publish_task_live_vcpu(seal());
    if !executor.live_task_authorities_match(
        seal(),
        &expected_mm_access,
        &projection.page_tables,
        &projection.protections,
    ) {
        carrick_fatal::carrick_fatal!(
            "hvpatch::mm_authority",
            "task runtime authorities mismatch after attach swap: mm_generation={mm_generation} asid_generation={asid_generation}"
        );
    }
    if state.parked_task.lock().replace(parked).is_some() {
        carrick_fatal::carrick_fatal!(
            "hvpatch::task_activation",
            "concurrent replacement of parked task state during attach: mm_generation={mm_generation} asid_generation={asid_generation}"
        );
    }
    Aarch64EngineCore::from_injected_task_only_backend(
        executor,
        vcpu,
        projection.page_tables,
        projection.protections,
        projection.process_asid,
        mm_generation,
        asid_generation,
    )
}

fn validate_task_only_runtime_projection(
    projection: &Aarch64TaskRuntimeProjection,
    cpu: &carrick_hal::threaded::GuestCpuState,
) -> Result<(), TrapError> {
    let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = cpu else {
        return Err(TrapError::Hypervisor(
            "HVPatch AArch64 task projection rejected non-AArch64 CPU state".to_owned(),
        ));
    };
    let Some(process_asid) = projection.process_asid else {
        return Err(TrapError::Hypervisor(
            "HVPatch task projection has no numeric process ASID".to_owned(),
        ));
    };
    let cpu_asid = (cpu.ttbr0 >> 48) as u16;
    if cpu.ttbr0 != cpu.ttbr1 || cpu_asid != process_asid {
        return Err(TrapError::Hypervisor(format!(
            "HVPatch task projection ASID {process_asid} does not match CPU TTBR pair 0x{:x}/0x{:x}",
            cpu.ttbr0, cpu.ttbr1
        )));
    }
    const TTBR_ROOT_MASK: u64 = (1_u64 << 48) - 1;
    let root = cpu.ttbr0 & TTBR_ROOT_MASK;
    if let Some(base) = projection.page_tables.root_base()
        && base != root
    {
        return Err(TrapError::Hypervisor(format!(
            "HVPatch task projection manager root 0x{:x} does not match CPU TTBR root 0x{root:x}",
            base
        )));
    }
    Ok(())
}

pub fn detach_task_only_engine<V: Aarch64TaskOnlyCarrier>(
    state: &Aarch64TaskOnlyEngineState<V>,
    engine: Aarch64EngineCore<V>,
) -> (V, V::Vcpu) {
    let (mut executor, vcpu, projection) = engine.into_injected_task_only_backend();
    let expected_mm_access = executor.live_task_mm_access(seal());
    if !executor.live_task_authorities_match(
        seal(),
        &expected_mm_access,
        &projection.page_tables,
        &projection.protections,
    ) {
        carrick_fatal::carrick_fatal!(
            "hvpatch::mm_authority",
            "task runtime authorities mismatch during detach"
        );
    }
    let mut parked = state.parked_task.lock().take().unwrap_or_else(|| {
        carrick_fatal::carrick_fatal!(
            "hvpatch::task_activation",
            "parked task placeholder missing during detach"
        );
    });
    executor.clear_task_live_vcpu(seal());
    executor.swap_live_task(seal(), &mut parked);
    if state.parked_task.lock().replace(parked).is_some() {
        carrick_fatal::carrick_fatal!(
            "hvpatch::task_activation",
            "restoring parked task during detach encountered unexpected resident state"
        );
    }
    if let Err(error) = state.runtime_projection.put(projection) {
        carrick_fatal::carrick_fatal!(
            "hvpatch::runtime_projection",
            "restoring runtime projection during detach failed: error={error}"
        );
    }
    (executor, vcpu)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu_state(ttbr: u64) -> carrick_hal::threaded::GuestCpuState {
        carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
            carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                gprs: [0; 31],
                pc: 0,
                pstate: 0,
                trap_pc: 0,
                trap_pstate: 0,
                sp_el0: 0,
                elr_el1: 0,
                spsr_el1: 0,
                ttbr0: ttbr,
                ttbr1: ttbr,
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
                mm_generation: 1,
                asid_generation: 1,
            },
        )
    }

    fn runtime_projection(root: u64, asid: u16) -> Aarch64TaskRuntimeProjection {
        let initial_root = carrick_mem::memory::LINUX_PAGE_TABLES_BASE;
        let mut manager = carrick_mmu_core::aarch64::PageTableManager::new(
            carrick_mem::memory::stage1_hvpatch_page_tables(),
            initial_root,
            carrick_mem::memory::AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        if root != initial_root {
            manager.rebase(root, None).expect("rebase test manager");
        }
        Aarch64TaskRuntimeProjection {
            page_tables: Stage1Authority::new_with_manager(Some(manager)),
            protections: carrick_guest_mem::UserMemoryAuthority::from_legacy(std::sync::Arc::new(
                carrick_guest_mem::protections::MemoryProtections::default(),
            )),
            process_asid: Some(asid),
        }
    }

    #[test]
    fn task_only_runtime_projection_retains_one_exact_mm_binding() {
        let root = 0x9a_0000_0000;
        let projection = runtime_projection(root, 2);
        let expected_page_tables = projection.page_tables.clone();
        let expected_protections = projection.protections.clone();
        let slot = TaskOnlyRuntimeProjectionSlot::new(projection);
        let retained = slot.take().expect("take exact runtime binding");
        assert!(retained.shares_exact_mm_authority(&expected_page_tables, &expected_protections));
        assert_eq!(retained.page_tables.root_base(), Some(root));
        assert!(slot.take().is_err());
        slot.put(retained).expect("republish same runtime binding");
    }

    #[test]
    fn task_only_runtime_projection_slot_republishes_exec_replacement_exactly_once() {
        let old_root = carrick_mem::memory::LINUX_PAGE_TABLES_BASE;
        let replacement_root = 0x9a_0000_0000;
        let slot = TaskOnlyRuntimeProjectionSlot::new(runtime_projection(old_root, 1));

        let old = slot.take().expect("take predecessor projection");
        assert_eq!(old.page_tables.root_base(), Some(old_root));
        assert!(slot.take().is_err(), "a loaded projection is non-cloneable");

        let replacement = runtime_projection(replacement_root, 2);
        let replacement_protections = replacement.protections.clone();
        slot.put(replacement).expect("publish exec replacement");
        assert!(
            slot.put(old).is_err(),
            "detach cannot overwrite an already-published projection"
        );

        let reloaded = slot.take().expect("reload replacement projection");
        assert_eq!(reloaded.process_asid, Some(2));
        assert_eq!(reloaded.page_tables.root_base(), Some(replacement_root));
        assert!(
            reloaded
                .protections
                .same_authority(&replacement_protections)
        );
    }

    #[test]
    fn task_only_projection_preflight_rejects_root_or_numeric_asid_drift() {
        let root = 0x9a_0000_0000;
        let projection = runtime_projection(root, 2);
        let exact_ttbr = (2_u64 << 48) | root;
        let signed_failure_projection =
            runtime_projection(carrick_mem::memory::LINUX_PAGE_TABLES_BASE, 1);
        assert!(
            validate_task_only_runtime_projection(
                &signed_failure_projection,
                &cpu_state(exact_ttbr),
            )
            .unwrap_err()
            .to_string()
            .contains("does not match CPU TTBR pair"),
            "the exact signed old-projection/new-CPU state must fail before attach"
        );
        validate_task_only_runtime_projection(&projection, &cpu_state(exact_ttbr))
            .expect("exact task-only projection");

        let wrong_root = (2_u64 << 48) | (root + 0x4000);
        assert!(
            validate_task_only_runtime_projection(&projection, &cpu_state(wrong_root))
                .unwrap_err()
                .to_string()
                .contains("manager root")
        );
        let wrong_asid = (3_u64 << 48) | root;
        assert!(
            validate_task_only_runtime_projection(&projection, &cpu_state(wrong_asid))
                .unwrap_err()
                .to_string()
                .contains("does not match CPU TTBR pair")
        );
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum CarrierEvent {
        BackendRuntimeTask,
        RegisterForeignMm,
        BackendActivate,
        UnregisterForeignMm,
        PublishPendingForkFrameReceipts {
            backend_activated: bool,
            registration_parked: bool,
        },
        TakeRegistration(u64),
        ParkedRegistrationMut,
        SwapLiveTask {
            executor_mm: u64,
            parked_mm: u64,
        },
        PublishTaskLiveVcpu(u64),
        ClearTaskLiveVcpu(u64),
        LiveTaskAuthoritiesMatch(u64),
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct RecordingRegistration(u64);

    struct RecordingParkedAccessKey;

    struct RecordingPreparedTask {
        backend: RecordingBackend,
    }

    struct RecordingBackend {
        log: Arc<parking_lot::Mutex<Vec<CarrierEvent>>>,
        mm_access: u64,
        fail_activate: bool,
        foreign_mm_registered: bool,
        activated: Arc<std::sync::atomic::AtomicBool>,
        registration: Option<RecordingRegistration>,
    }

    struct RecordingParkedTask {
        log: Arc<parking_lot::Mutex<Vec<CarrierEvent>>>,
        mm_access: u64,
        page_tables: Stage1Authority,
        protections: UserMemoryAuthority,
        backend_activated: Arc<std::sync::atomic::AtomicBool>,
        published_receipts: usize,
        registration: Option<RecordingRegistration>,
    }

    #[derive(Clone)]
    struct RecordingKick;

    impl carrick_hal::VcpuKick for RecordingKick {
        fn kick(&self) {}
    }

    struct RecordingVcpu;

    impl crate::vmm::Aarch64Vcpu for RecordingVcpu {
        fn get_reg(&self, _: carrick_hal::Reg) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn set_reg(&mut self, _: carrick_hal::Reg, _: u64) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_sys_reg(&self, _: carrick_hal::SysReg) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn set_sys_reg(&mut self, _: carrick_hal::SysReg, _: u64) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_vreg(&self, _: u32) -> Result<u128, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn set_vreg(&mut self, _: u32, _: u128) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_fpcr(&self) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn set_fpcr(&mut self, _: u64) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_fpsr(&self) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn set_fpsr(&mut self, _: u64) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_esr_el1(&self) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn get_far_el1(&self) -> Result<u64, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn snapshot(&self) -> Result<Aarch64VcpuSnapshot, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn restore(&mut self, _: &Aarch64VcpuSnapshot) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
        fn run(&mut self) -> Result<crate::vmm::Aarch64Exit, TrapError> {
            panic!("unused recording vCPU method")
        }
        fn kick(&self) -> Result<(), TrapError> {
            panic!("unused recording vCPU method")
        }
    }

    struct RecordingTaskOnlyCarrier {
        log: Arc<parking_lot::Mutex<Vec<CarrierEvent>>>,
        mm_access: u64,
        page_tables: Stage1Authority,
        protections: UserMemoryAuthority,
        bound_stage1: Option<Stage1Authority>,
    }

    impl carrick_hal::GuestVmBackend for RecordingTaskOnlyCarrier {
        fn host_ptr(&self, _: u64, _: usize) -> Option<*mut u8> {
            None
        }
        fn write_gpa(&self, _: u64, _: &[u8]) -> Result<(), TrapError> {
            panic!("unused recording backend method")
        }
        fn fork_ram_strategy(&self) -> crate::vmm::ForkRamStrategy {
            panic!("unused recording backend method")
        }
    }

    #[allow(unused_variables)]
    impl Aarch64Vmm for RecordingTaskOnlyCarrier {
        type Vcpu = RecordingVcpu;
        type AnonymousDiscard = ();
        type KickHandle = RecordingKick;
        type SiblingBuilder = ();
        type ProcessBuilder = ();

        fn bind_stage1_page_tables(&mut self, authority: Stage1Authority) {
            self.bound_stage1 = Some(authority);
        }
        fn carrier_maintenance_root(
            &self,
        ) -> Result<carrick_mem::memory::CarrierMaintenanceRoot, TrapError> {
            Ok(carrick_mem::memory::CarrierMaintenanceRoot::new(
                carrick_guest_mem::Gpa::new(carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE),
            ))
        }
        fn publish_user_executable(
            &self,
            _: u64,
            _: u64,
        ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
            panic!("unused recording backend method")
        }
        fn map_stage2(
            &mut self,
            _: u64,
            _: *mut u8,
            _: u64,
            _: carrick_hal::MemPerms,
        ) -> Result<(), TrapError> {
            panic!("unused recording backend method")
        }
        fn read_gpa(&self, _: u64, _: usize) -> Result<Vec<u8>, TrapError> {
            panic!("unused recording backend method")
        }
        fn protections(&self) -> Option<carrick_guest_mem::LegacyProtectionRead<'_>> {
            panic!("unused recording backend method")
        }
        fn translated_read(
            &self,
            _: u64,
            _: u64,
            _: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            panic!("unused recording backend method")
        }
        fn translated_write(
            &mut self,
            _: u64,
            _: u64,
            _: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            panic!("unused recording backend method")
        }
        fn set_no_access(&mut self, _: u64, _: usize, _: bool) {
            panic!("unused recording backend method")
        }
        fn zero_backing(&mut self, _: u64, _: usize) -> Result<(), carrick_guest_mem::MemoryError> {
            panic!("unused recording backend method")
        }
        fn add_alias(
            &mut self,
            _: u64,
            _: u64,
            _: u64,
            _: &[u8],
            _: carrick_hal::HostAliasBacking,
        ) -> Result<(u64, bool), TrapError> {
            panic!("unused recording backend method")
        }
        fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
            panic!("unused recording backend method")
        }
        fn execve_rebuild(
            &mut self,
            _: &mut Self::Vcpu,
            _: &carrick_mem::memory::AddressSpace,
        ) -> Result<(), TrapError> {
            panic!("unused recording backend method")
        }
        fn kick_handle(&self) -> Self::KickHandle {
            RecordingKick
        }
        fn build_sibling_builder(
            &self,
            _: &Self::Vcpu,
            _: carrick_hal::GuestEntryRegs,
        ) -> Result<Self::SiblingBuilder, TrapError> {
            panic!("unused recording backend method")
        }
        fn materialize_sibling(_: Self::SiblingBuilder) -> Result<(Self, Self::Vcpu), TrapError> {
            panic!("unused recording backend method")
        }
        fn set_guest_sp(&self, _: &Self::Vcpu, _: u64) -> Result<(), TrapError> {
            panic!("unused recording backend method")
        }
        fn fresh_fork_kicker(&self) -> Arc<dyn carrick_hal::VcpuRegistry> {
            panic!("unused recording backend method")
        }
        fn prepare_owner_frame_grant(
            &self,
            _: crate::user_transfer::TransferTarget,
            _: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<crate::user_transfer::TransferPreparation, TrapError> {
            panic!("unused recording backend method")
        }
    }

    // SAFETY: every recording associated type is plain owned data or Arc<Mutex<_>>
    // with no executor, vCPU, mailbox binding, or host-thread affinity.
    unsafe impl Aarch64TaskOnlyCarrier for RecordingTaskOnlyCarrier {
        type CarrierTaskStateDirectory = ();
        type ChildKernelBinding = ();
        type ThreadServices = ();
        type PreparedCarrierTask = RecordingPreparedTask;
        type TaskOnlyBackend = RecordingBackend;
        type ParkedTask = RecordingParkedTask;
        type TaskRegistration = RecordingRegistration;
        type MmAccessAuthority = u64;
        type CarrierCustody = Arc<parking_lot::Mutex<Vec<CarrierEvent>>>;
        type ParkedAccessKey = RecordingParkedAccessKey;

        fn sibling_builder_services(
            _seal: TaskOnlySeal<Self>,
            _builder: &Self::SiblingBuilder,
        ) -> Self::ThreadServices {
        }
        fn process_builder_services(
            _seal: TaskOnlySeal<Self>,
            _builder: &Self::ProcessBuilder,
        ) -> Self::ThreadServices {
        }
        fn stage_process_builder_with_reservation(
            _seal: TaskOnlySeal<Self>,
            _builder: &mut Self::ProcessBuilder,
            _reserve: impl FnMut(
                usize,
                usize,
                carrick_hal::FrameEventCapacity,
            )
                -> Result<carrick_hal::FrameInventoryReservation, TrapError>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }
        fn loaded_sibling_builder(
            &self,
            _seal: TaskOnlySeal<Self>,
        ) -> Result<Self::SiblingBuilder, TrapError> {
            panic!("unused recording carrier method")
        }
        fn parked_sibling_builder(
            _seal: TaskOnlySeal<Self>,
            _services: &Self::ThreadServices,
            _parked: &Self::ParkedTask,
        ) -> Self::SiblingBuilder {
            panic!("unused recording carrier method")
        }
        fn clear_sibling_builder_cow(
            _seal: TaskOnlySeal<Self>,
            _builder: &mut Self::SiblingBuilder,
        ) {
            panic!("unused recording carrier method")
        }

        fn prepare_sibling_task(
            _seal: TaskOnlySeal<Self>,
            _identity: CarrierTaskIdentity,
            _builder: Self::SiblingBuilder,
        ) -> Result<Self::PreparedCarrierTask, TrapError> {
            panic!("unused recording carrier method")
        }
        fn prepare_shared_process_task(
            _seal: TaskOnlySeal<Self>,
            _identity: CarrierTaskIdentity,
            _shared_kernel_mm: u64,
            _builder: Self::SiblingBuilder,
        ) -> Result<Self::PreparedCarrierTask, TrapError> {
            panic!("unused recording carrier method")
        }
        fn prepare_process_task(
            _seal: TaskOnlySeal<Self>,
            _identity: CarrierTaskIdentity,
            _builder: Self::ProcessBuilder,
        ) -> Result<Self::PreparedCarrierTask, TrapError> {
            panic!("unused recording carrier method")
        }
        fn commit_task(
            _seal: TaskOnlySeal<Self>,
            prepared: Self::PreparedCarrierTask,
            _directory: Arc<Self::CarrierTaskStateDirectory>,
        ) -> Result<Self::TaskOnlyBackend, TrapError> {
            Ok(prepared.backend)
        }
        fn abort_task(
            _seal: TaskOnlySeal<Self>,
            _prepared: Self::PreparedCarrierTask,
        ) -> Result<(), TrapError> {
            Ok(())
        }

        fn backend_custody(
            _seal: TaskOnlySeal<Self>,
            backend: &Self::TaskOnlyBackend,
        ) -> Result<Self::CarrierCustody, TrapError> {
            Ok(Arc::clone(&backend.log))
        }
        fn custody_frame_cow_owner_inventory(
            _seal: TaskOnlySeal<Self>,
            _custody: &Self::CarrierCustody,
        ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory> {
            panic!("unused recording carrier method")
        }
        fn backend_runtime_task(
            _seal: TaskOnlySeal<Self>,
            backend: &Self::TaskOnlyBackend,
            page_tables: Stage1Authority,
            protections: UserMemoryAuthority,
        ) -> Result<Self::ParkedTask, TrapError> {
            backend.log.lock().push(CarrierEvent::BackendRuntimeTask);
            Ok(RecordingParkedTask {
                log: Arc::clone(&backend.log),
                mm_access: backend.mm_access,
                page_tables,
                protections,
                backend_activated: Arc::clone(&backend.activated),
                published_receipts: 0,
                registration: None,
            })
        }
        fn backend_register_foreign_mm(
            _seal: TaskOnlySeal<Self>,
            backend: &mut Self::TaskOnlyBackend,
            _task: &Self::ParkedTask,
        ) -> Result<(), TrapError> {
            backend.foreign_mm_registered = true;
            backend.log.lock().push(CarrierEvent::RegisterForeignMm);
            Ok(())
        }
        fn backend_unregister_foreign_mm(
            _seal: TaskOnlySeal<Self>,
            backend: &mut Self::TaskOnlyBackend,
        ) {
            backend.foreign_mm_registered = false;
            backend.log.lock().push(CarrierEvent::UnregisterForeignMm);
        }
        fn backend_activate(
            _seal: TaskOnlySeal<Self>,
            backend: &Self::TaskOnlyBackend,
        ) -> Result<(), TrapError> {
            backend.log.lock().push(CarrierEvent::BackendActivate);
            if backend.fail_activate {
                return Err(TrapError::Hypervisor(
                    "injected inventory activation failure".to_owned(),
                ));
            }
            backend
                .activated
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        }
        fn backend_take_registration(
            _seal: TaskOnlySeal<Self>,
            backend: &mut Self::TaskOnlyBackend,
        ) -> Option<Self::TaskRegistration> {
            let reg = backend.registration.take();
            if let Some(RecordingRegistration(id)) = reg {
                backend.log.lock().push(CarrierEvent::TakeRegistration(id));
            }
            reg
        }
        fn backend_bind_child_kernel(
            _seal: TaskOnlySeal<Self>,
            _backend: &mut Self::TaskOnlyBackend,
            _binding: Self::ChildKernelBinding,
        ) -> Result<(), TrapError> {
            Ok(())
        }
        fn backend_apply_inventory(
            _seal: TaskOnlySeal<Self>,
            _backend: &Self::TaskOnlyBackend,
            _apply: impl FnOnce(
                carrick_hal::FrameInventoryCommit<()>,
            )
                -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }
        fn backend_shares_another_process_inventory(
            _seal: TaskOnlySeal<Self>,
            _backend: &Self::TaskOnlyBackend,
        ) -> bool {
            false
        }
        fn backend_prepare_inventory_retirement(
            _seal: TaskOnlySeal<Self>,
            _backend: &Self::TaskOnlyBackend,
            _commit: carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }
        fn backend_apply_inventory_retirement(
            _seal: TaskOnlySeal<Self>,
            _backend: &Self::TaskOnlyBackend,
            _apply: impl FnOnce(
                carrick_hal::FrameInventoryCommit<()>,
            )
                -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }

        fn parked_mm_access(
            _seal: TaskOnlySeal<Self>,
            parked: &Self::ParkedTask,
        ) -> Self::MmAccessAuthority {
            parked.mm_access
        }
        fn parked_authorities_match(
            _seal: TaskOnlySeal<Self>,
            parked: &Self::ParkedTask,
            mm_access: &Self::MmAccessAuthority,
            page_tables: &Stage1Authority,
            protections: &UserMemoryAuthority,
        ) -> bool {
            parked.mm_access == *mm_access
                && parked.page_tables.shares_exact_authority(page_tables)
                && parked.protections.same_authority(protections)
        }
        fn parked_publish_pending_fork_frame_receipts(
            _seal: TaskOnlySeal<Self>,
            parked: &mut Self::ParkedTask,
        ) {
            parked.published_receipts += 1;
            parked
                .log
                .lock()
                .push(CarrierEvent::PublishPendingForkFrameReceipts {
                    backend_activated: parked
                        .backend_activated
                        .load(std::sync::atomic::Ordering::Acquire),
                    registration_parked: parked.registration.is_some(),
                });
        }
        fn parked_registration(
            _seal: TaskOnlySeal<Self>,
            parked: &Self::ParkedTask,
        ) -> Option<&Self::TaskRegistration> {
            parked.registration.as_ref()
        }
        fn parked_registration_mut(
            _seal: TaskOnlySeal<Self>,
            parked: &mut Self::ParkedTask,
        ) -> &mut Option<Self::TaskRegistration> {
            parked.log.lock().push(CarrierEvent::ParkedRegistrationMut);
            &mut parked.registration
        }

        fn registration_shares_another_process_inventory(
            _seal: TaskOnlySeal<Self>,
            _registration: &Self::TaskRegistration,
        ) -> bool {
            false
        }
        fn registration_prepare_inventory_retirement(
            _seal: TaskOnlySeal<Self>,
            _registration: &Self::TaskRegistration,
            _commit: carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }
        fn registration_apply_inventory_retirement(
            _seal: TaskOnlySeal<Self>,
            _registration: &Self::TaskRegistration,
            _apply: impl FnOnce(
                carrick_hal::FrameInventoryCommit<()>,
            )
                -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
        ) -> Result<(), TrapError> {
            panic!("unused recording carrier method")
        }
        fn registration_cleanup(
            _seal: TaskOnlySeal<Self>,
            registration: Self::TaskRegistration,
        ) -> Result<(), TrapError> {
            RECORDED_CLEANUPS.with(|slot| slot.borrow_mut().push(registration.0));
            Ok(())
        }

        fn swap_live_task(&mut self, _seal: TaskOnlySeal<Self>, parked: &mut Self::ParkedTask) {
            self.log.lock().push(CarrierEvent::SwapLiveTask {
                executor_mm: self.mm_access,
                parked_mm: parked.mm_access,
            });
            std::mem::swap(&mut self.mm_access, &mut parked.mm_access);
            std::mem::swap(&mut self.page_tables, &mut parked.page_tables);
            std::mem::swap(&mut self.protections, &mut parked.protections);
        }
        fn publish_task_live_vcpu(&self, _seal: TaskOnlySeal<Self>) {
            self.log
                .lock()
                .push(CarrierEvent::PublishTaskLiveVcpu(self.mm_access));
        }
        fn clear_task_live_vcpu(&self, _seal: TaskOnlySeal<Self>) {
            self.log
                .lock()
                .push(CarrierEvent::ClearTaskLiveVcpu(self.mm_access));
        }
        fn live_task_mm_access(&self, _seal: TaskOnlySeal<Self>) -> Self::MmAccessAuthority {
            self.mm_access
        }
        fn live_task_authorities_match(
            &self,
            _seal: TaskOnlySeal<Self>,
            mm_access: &Self::MmAccessAuthority,
            page_tables: &Stage1Authority,
            protections: &UserMemoryAuthority,
        ) -> bool {
            self.log
                .lock()
                .push(CarrierEvent::LiveTaskAuthoritiesMatch(self.mm_access));
            self.mm_access == *mm_access
                && self.page_tables.shares_exact_authority(page_tables)
                && self.protections.same_authority(protections)
        }

        fn current_thread_executor_allocations(
            _seal: TaskOnlySeal<Self>,
        ) -> ExecutorAllocationCounts {
            ExecutorAllocationCounts {
                vcpu_creates: 0,
                mailbox_claims: 0,
            }
        }
    }

    thread_local! {
        static RECORDED_CLEANUPS: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn take_recorded_cleanups() -> Vec<u64> {
        RECORDED_CLEANUPS.with(|slot| std::mem::take(&mut *slot.borrow_mut()))
    }

    fn zero_snapshot() -> Aarch64VcpuSnapshot {
        Aarch64VcpuSnapshot {
            gprs: [0; 31],
            pc: 0,
            pstate: 0,
            sp_el0: 0,
            sp_el1: 0,
            elr_el1: 0,
            spsr_el1: 0,
            ttbr0: 0,
            ttbr1: 0,
            tcr: 0,
            sctlr: 0,
            mair: 0,
            vbar: 0,
            cpacr: 0,
            cntkctl_el1: 0,
            tpidr_el0: 0,
            tpidrro_el0: 0,
            tpidr_el1: 0,
            contextidr_el1: 0,
            actlr_el1: 0,
            vregs: [0; 32],
            fpsr: 0,
            fpcr: 0,
        }
    }

    fn committed_recording_state(
        projection: Aarch64TaskRuntimeProjection,
        mm_access: u64,
        registration_id: u64,
        fail_activate: bool,
    ) -> (
        Aarch64TaskOnlyEngineState<RecordingTaskOnlyCarrier>,
        Arc<parking_lot::Mutex<Vec<CarrierEvent>>>,
    ) {
        let log = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let prepared = Aarch64PreparedTaskOnlyEngineState::<RecordingTaskOnlyCarrier> {
            thread_services: (),
            carrier: RecordingPreparedTask {
                backend: RecordingBackend {
                    log: Arc::clone(&log),
                    mm_access,
                    fail_activate,
                    foreign_mm_registered: false,
                    activated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    registration: Some(RecordingRegistration(registration_id)),
                },
            },
            snapshot: zero_snapshot(),
            page_tables: projection.page_tables,
            protections: projection.protections,
            process_asid: projection.process_asid,
            _not_send: std::marker::PhantomData,
        };
        let state = prepared
            .commit(Arc::new(()))
            .expect("commit recording task-only state");
        (state, log)
    }

    #[test]
    fn task_only_child_activation_publishes_receipts_after_inventory_activation() {
        const CHILD_MM: u64 = 0x8000_0000_0000_0042;
        const REG_ID: u64 = 0xdead_beef_0000_0007;
        const ROOT: u64 = 0x9a_0000_0000;

        take_recorded_cleanups();

        // Success path: backend activation precedes fork-frame receipt
        // publication (exactly once), which precedes registration park.
        let (mut state, log) =
            committed_recording_state(runtime_projection(ROOT, 2), CHILD_MM, REG_ID, false);
        state
            .activate_child()
            .expect("activate_child must succeed on a fresh committed task");

        let events = log.lock().clone();
        assert_eq!(
            events,
            vec![
                CarrierEvent::BackendRuntimeTask,
                CarrierEvent::RegisterForeignMm,
                CarrierEvent::BackendActivate,
                CarrierEvent::PublishPendingForkFrameReceipts {
                    backend_activated: true,
                    registration_parked: false,
                },
                CarrierEvent::TakeRegistration(REG_ID),
                CarrierEvent::ParkedRegistrationMut,
            ],
            "activate_child must activate inventory before publishing receipts and publish before parking registration"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    CarrierEvent::PublishPendingForkFrameReceipts { .. }
                ))
                .count(),
            1,
            "activation must publish pending fork-frame receipts exactly once"
        );
        state.with_parked_task(RecordingParkedAccessKey, |parked| {
            let parked = parked
                .as_ref()
                .expect("activate_child must park the activated task");
            assert_eq!(parked.mm_access, CHILD_MM);
            assert_eq!(parked.published_receipts, 1);
            assert_eq!(parked.registration, Some(RecordingRegistration(REG_ID)));
        });

        // Double activation must be refused without touching carrier state.
        log.lock().clear();
        let err = state
            .activate_child()
            .expect_err("second activate_child must be refused");
        assert!(
            err.to_string().contains("activated twice"),
            "unexpected double-activation error: {err}"
        );
        assert!(
            log.lock().is_empty(),
            "refused double activation must invoke no carrier hooks"
        );
        state.with_parked_task(RecordingParkedAccessKey, |parked| {
            let parked = parked.as_ref().expect("parked task stays intact");
            assert_eq!(parked.published_receipts, 1);
            assert_eq!(parked.registration, Some(RecordingRegistration(REG_ID)));
        });

        // Retirement cleans up the parked registration once.
        state.retire().expect("retire activated task");
        assert_eq!(take_recorded_cleanups(), vec![REG_ID]);

        // Failure path: when inventory activation fails, foreign MM is
        // unregistered and neither receipt publication nor registration park runs.
        const FAILED_REG_ID: u64 = 0xdead_beef_0000_0009;
        let (mut failed_state, failed_log) = committed_recording_state(
            runtime_projection(ROOT, 3),
            CHILD_MM + 1,
            FAILED_REG_ID,
            true,
        );
        let err = failed_state
            .activate_child()
            .expect_err("failed backend_activate must propagate error");
        assert!(
            err.to_string()
                .contains("injected inventory activation failure"),
            "unexpected activation failure error: {err}"
        );
        assert_eq!(
            *failed_log.lock(),
            vec![
                CarrierEvent::BackendRuntimeTask,
                CarrierEvent::RegisterForeignMm,
                CarrierEvent::BackendActivate,
                CarrierEvent::UnregisterForeignMm,
            ],
            "failed activation must roll back foreign MM without publishing receipts or parking registration"
        );
        failed_state.with_parked_task(RecordingParkedAccessKey, |parked| {
            assert!(parked.is_none(), "failed activation must not park a task");
        });
        assert!(!failed_state.backend.foreign_mm_registered);
        assert_eq!(
            failed_state.backend.registration,
            Some(RecordingRegistration(FAILED_REG_ID))
        );
        failed_state.retire().expect("retire unactivated task");
        assert_eq!(take_recorded_cleanups(), Vec::<u64>::new());
    }

    #[test]
    fn task_only_attach_and_detach_transfer_the_live_runtime_projection() {
        const IDLE_MM: u64 = 0x8000_0000_0000_0001;
        const CHILD_MM: u64 = 0x8000_0000_0000_0055;
        const REG_ID: u64 = 0xdead_beef_0000_0013;
        const ROOT: u64 = 0x9a_0000_0000;
        const ASID: u16 = 0x1234;
        const MM_GEN: u64 = 0xfeed_0001;
        const ASID_GEN: u64 = 0xfeed_0002;

        take_recorded_cleanups();

        let projection = runtime_projection(ROOT, ASID);
        let expected_page_tables = projection.page_tables.clone();
        let expected_protections = projection.protections.clone();
        let (mut state, log) = committed_recording_state(projection, CHILD_MM, REG_ID, false);
        state
            .activate_child()
            .expect("activate child before attach");
        log.lock().clear();

        let exact_ttbr = (u64::from(ASID) << 48) | ROOT;
        state
            .preflight_runtime_projection(&cpu_state(exact_ttbr))
            .expect("preflight accepts matching parked projection");
        assert!(!state.runtime_projection.is_loaded());

        let idle_projection = runtime_projection(carrick_mem::memory::LINUX_PAGE_TABLES_BASE, 1);
        let executor = RecordingTaskOnlyCarrier {
            log: Arc::clone(&log),
            mm_access: IDLE_MM,
            page_tables: idle_projection.page_tables,
            protections: idle_projection.protections,
            bound_stage1: None,
        };

        let engine: Aarch64EngineCore<RecordingTaskOnlyCarrier> = attach_task_only_engine(
            &state,
            executor,
            RecordingVcpu,
            MM_GEN,
            ASID_GEN,
            &cpu_state(exact_ttbr),
        );

        assert!(
            state.runtime_projection.is_loaded(),
            "attach must move the runtime projection out of the parked slot"
        );
        assert!(
            state.runtime_projection.take().is_err(),
            "loaded runtime projection cannot be taken a second time"
        );
        let live_projection = engine.runtime_projection();
        assert!(
            live_projection.shares_exact_mm_authority(&expected_page_tables, &expected_protections),
            "attached engine must carry the exact page tables and protections"
        );
        assert_eq!(live_projection.page_tables.root_base(), Some(ROOT));
        assert_eq!(live_projection.process_asid, Some(ASID));
        assert_eq!(engine.vm().mm_access, CHILD_MM);
        assert!(
            engine
                .vm()
                .bound_stage1
                .as_ref()
                .is_some_and(|bound| bound.shares_exact_authority(&expected_page_tables)),
            "attach must bind the child's stage-1 authority onto the executor"
        );
        state.with_parked_task(RecordingParkedAccessKey, |parked| {
            assert_eq!(
                parked
                    .as_ref()
                    .expect("idle placeholder stays parked while loaded")
                    .mm_access,
                IDLE_MM
            );
        });
        assert_eq!(
            *log.lock(),
            vec![
                CarrierEvent::SwapLiveTask {
                    executor_mm: IDLE_MM,
                    parked_mm: CHILD_MM,
                },
                CarrierEvent::PublishTaskLiveVcpu(CHILD_MM),
                CarrierEvent::LiveTaskAuthoritiesMatch(CHILD_MM),
            ],
            "attach must swap live task, publish live vCPU, and verify authorities in order"
        );

        log.lock().clear();
        let (executor, _vcpu) = detach_task_only_engine(&state, engine);
        assert_eq!(
            *log.lock(),
            vec![
                CarrierEvent::LiveTaskAuthoritiesMatch(CHILD_MM),
                CarrierEvent::ClearTaskLiveVcpu(CHILD_MM),
                CarrierEvent::SwapLiveTask {
                    executor_mm: CHILD_MM,
                    parked_mm: IDLE_MM,
                },
            ],
            "detach must verify authorities, clear live vCPU, and swap parked task back in order"
        );
        assert_eq!(executor.mm_access, IDLE_MM);
        state.with_parked_task(RecordingParkedAccessKey, |parked| {
            let parked = parked.as_ref().expect("detach restores parked child task");
            assert_eq!(parked.mm_access, CHILD_MM);
            assert_eq!(parked.registration, Some(RecordingRegistration(REG_ID)));
        });
        assert!(
            !state.runtime_projection.is_loaded(),
            "detach must return the runtime projection to the parked slot"
        );
        let restored = state
            .runtime_projection
            .take()
            .expect("detached runtime projection must be readable");
        assert!(
            restored.shares_exact_mm_authority(&expected_page_tables, &expected_protections),
            "detached runtime projection must preserve exact MM authorities"
        );
        assert_eq!(restored.page_tables.root_base(), Some(ROOT));
        assert_eq!(restored.process_asid, Some(ASID));
        state
            .runtime_projection
            .put(restored)
            .expect("republish runtime projection before retire");

        state.retire().expect("retire detached task");
        assert_eq!(take_recorded_cleanups(), vec![REG_ID]);
    }
}
