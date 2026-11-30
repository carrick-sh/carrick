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

use crate::stage1_authority::Stage1Authority;
use crate::vmm::Aarch64Vmm;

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

/// The carrier half of task-only engine state.
///
/// # Safety
///
/// [`Aarch64TaskOnlyEngineState`] is `Send` for every implementor. An
/// implementor promises that its task-only types (`TaskOnlyBackend`,
/// `ParkedTask`, `TaskRegistration`, `ThreadServices`, `CarrierCustody`,
/// `MmAccessAuthority`) carry no vCPU, mailbox binding, VM owner or host-thread
/// identity, only task-owned shared authorities and mapping metadata whose
/// pointees the registration retains, so a parked task may move between host
/// threads.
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

    // ── Builders ────────────────────────────────────────────────────────────

    fn sibling_builder_services(builder: &Self::SiblingBuilder) -> Self::ThreadServices;
    fn process_builder_services(builder: &Self::ProcessBuilder) -> Self::ThreadServices;
    fn stage_process_builder_with_reservation(
        builder: &mut Self::ProcessBuilder,
        reserve: impl FnMut(
            usize,
            usize,
            carrick_hal::FrameEventCapacity,
        ) -> Result<carrick_hal::FrameInventoryReservation, TrapError>,
    ) -> Result<(), TrapError>;
    /// A sibling builder for the task currently loaded on this VM.
    fn loaded_sibling_builder(&self) -> Result<Self::SiblingBuilder, TrapError>;
    /// A sibling builder for a parked task.
    fn parked_sibling_builder(
        services: &Self::ThreadServices,
        parked: &Self::ParkedTask,
    ) -> Self::SiblingBuilder;
    /// Drop the builder's COW authority and identity: a birth template must
    /// not carry the parent's.
    fn clear_sibling_builder_cow(builder: &mut Self::SiblingBuilder);

    // ── Carrier task rows ───────────────────────────────────────────────────

    fn prepare_sibling_task(
        identity: CarrierTaskIdentity,
        builder: Self::SiblingBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn prepare_shared_process_task(
        identity: CarrierTaskIdentity,
        shared_kernel_mm: u64,
        builder: Self::SiblingBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn prepare_process_task(
        identity: CarrierTaskIdentity,
        builder: Self::ProcessBuilder,
    ) -> Result<Self::PreparedCarrierTask, TrapError>;
    fn commit_task(
        prepared: Self::PreparedCarrierTask,
        directory: Arc<Self::CarrierTaskStateDirectory>,
    ) -> Result<Self::TaskOnlyBackend, TrapError>;
    fn abort_task(prepared: Self::PreparedCarrierTask) -> Result<(), TrapError>;

    // ── A committed row (no executor) ───────────────────────────────────────

    fn backend_custody(backend: &Self::TaskOnlyBackend) -> Result<Self::CarrierCustody, TrapError>;
    fn custody_frame_cow_owner_inventory(
        custody: &Self::CarrierCustody,
    ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory>;
    fn backend_runtime_task(
        backend: &Self::TaskOnlyBackend,
        page_tables: Stage1Authority,
        protections: UserMemoryAuthority,
    ) -> Result<Self::ParkedTask, TrapError>;
    fn backend_register_foreign_mm(
        backend: &mut Self::TaskOnlyBackend,
        task: &Self::ParkedTask,
    ) -> Result<(), TrapError>;
    fn backend_unregister_foreign_mm(backend: &mut Self::TaskOnlyBackend);
    fn backend_activate(backend: &Self::TaskOnlyBackend) -> Result<(), TrapError>;
    fn backend_take_registration(
        backend: &mut Self::TaskOnlyBackend,
    ) -> Option<Self::TaskRegistration>;
    fn backend_bind_child_kernel(
        backend: &mut Self::TaskOnlyBackend,
        binding: Self::ChildKernelBinding,
    ) -> Result<(), TrapError>;
    fn backend_apply_inventory(
        backend: &Self::TaskOnlyBackend,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryApplyReceipt, TrapError>,
    ) -> Result<(), TrapError>;
    fn backend_shares_another_process_inventory(backend: &Self::TaskOnlyBackend) -> bool;
    fn backend_prepare_inventory_retirement(
        backend: &Self::TaskOnlyBackend,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError>;
    fn backend_apply_inventory_retirement(
        backend: &Self::TaskOnlyBackend,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
    ) -> Result<(), TrapError>;

    // ── A parked task and its registration ──────────────────────────────────

    fn parked_mm_access(parked: &Self::ParkedTask) -> Self::MmAccessAuthority;
    fn parked_authorities_match(
        parked: &Self::ParkedTask,
        mm_access: &Self::MmAccessAuthority,
        page_tables: &Stage1Authority,
        protections: &UserMemoryAuthority,
    ) -> bool;
    fn parked_publish_pending_fork_frame_receipts(parked: &mut Self::ParkedTask);
    fn parked_registration(parked: &Self::ParkedTask) -> Option<&Self::TaskRegistration>;
    fn parked_registration_mut(
        parked: &mut Self::ParkedTask,
    ) -> &mut Option<Self::TaskRegistration>;

    fn registration_shares_another_process_inventory(registration: &Self::TaskRegistration)
    -> bool;
    fn registration_prepare_inventory_retirement(
        registration: &Self::TaskRegistration,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), TrapError>;
    fn registration_apply_inventory_retirement(
        registration: &Self::TaskRegistration,
        apply: impl FnOnce(
            carrick_hal::FrameInventoryCommit<()>,
        ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, TrapError>,
    ) -> Result<(), TrapError>;
    fn registration_cleanup(registration: Self::TaskRegistration) -> Result<(), TrapError>;

    // ── The executor's live task half ───────────────────────────────────────

    /// Exchange the executor's live task half with a parked one.
    fn swap_live_task(&mut self, parked: &mut Self::ParkedTask);
    fn publish_task_live_vcpu(&self);
    fn clear_task_live_vcpu(&self);
    fn live_task_mm_access(&self) -> Self::MmAccessAuthority;
    fn live_task_authorities_match(
        &self,
        mm_access: &Self::MmAccessAuthority,
        page_tables: &Stage1Authority,
        protections: &UserMemoryAuthority,
    ) -> bool;

    // ── The no-executor-allocation boundary ─────────────────────────────────

    /// This host thread's executor-local allocation counts.
    fn current_thread_executor_allocations() -> ExecutorAllocationCounts;
    /// Count one task-only materialization (a carrier test hook; production
    /// carriers leave it empty).
    fn note_task_only_materialization() {}
}
