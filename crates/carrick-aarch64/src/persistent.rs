//! The carrier operations a persistent executor pool needs: building the
//! pool's workers, moving a task's engine state onto and off a worker, the
//! worker's guest idle entry, and retiring a detached task's address space.
//!
//! These were HVF free functions that `carrick-runtime`'s persistent executor
//! called by name, which kept that executor macOS-only. They are now methods
//! of the carrier, so the executor can be generic over it (#3368 S3-P1b). HVF
//! is the only instance; the soft AArch64 pool joins in S3-P2.
//!
//! Visibility is unchanged: every method replaces a `pub fn` of the same
//! carrier, so nothing becomes callable that was not. The task-only state's
//! own invariants stay behind [`crate::task_only::TaskOnlySeal`]; the methods
//! here take that state only through its public methods and the carrier's
//! parked-task key.

use carrick_hal::TrapError;

use crate::engine::{Aarch64EngineCore, Aarch64TaskEngineState};
use crate::task_only::{Aarch64TaskOnlyCarrier, Aarch64TaskOnlyEngineState};
use crate::vmm::Aarch64Exit;

/// A carrier that runs tasks on a fixed pool of persistent executors.
pub trait Aarch64PersistentCarrier: Aarch64TaskOnlyCarrier {
    /// The authority a carrier hands its executor factory: it creates each
    /// worker's VM half and vCPU.
    type ExecutorFactoryAuthority: Clone + Send + Sync;
    /// A parked native-service continuation an idle worker can take.
    type NativeService;
    /// Proof that a detached task's reusable stage-1 root slot was retired.
    type MmRootRetirementProof;

    // ── Executors ───────────────────────────────────────────────────────────

    /// Take the factory authority from the root engine.
    fn persistent_executor_factory_authority(
        engine: &mut Aarch64EngineCore<Self>,
    ) -> Result<Self::ExecutorFactoryAuthority, TrapError>;
    /// The identity of a worker's vCPU (stable for the worker's life).
    fn persistent_vcpu_identity(vcpu: &Self::Vcpu) -> u64;
    /// The hardware kick for the vCPU an engine runs on: the handle, the vCPU
    /// identity and the owner thread port.
    fn persistent_hardware_kick(engine: &Aarch64EngineCore<Self>) -> (Self::KickHandle, u64, u32);
    /// The hardware kick for an idle worker's vCPU.
    fn persistent_vcpu_hardware_kick(vcpu: &Self::Vcpu) -> (Self::KickHandle, u64, u32);
    /// The mailbox slot the engine's vCPU leases, if any.
    fn leased_mailbox_slot(engine: &Aarch64EngineCore<Self>) -> Option<usize>;
    /// Record which vCPU drives the scheduler zone slot `slot`.
    fn bind_zone_slot_vcpu(slot: usize, vcpu: u64);
    /// The interrupt target that reschedules `vcpu`.
    fn reschedule_target(vcpu: u64) -> Result<u64, TrapError>;
    /// The carrier's maintenance TTBR, which the guest scheduler switches an
    /// idle vCPU to.
    fn carrier_maintenance_ttbr(&self) -> Result<u64, TrapError>;
    /// Destroy a worker's vCPU on its own thread as the worker exits.
    fn destroy_worker_vcpu(&mut self, vcpu: &mut Self::Vcpu);
    /// Invalidate `asid` on an idle worker's vCPU.
    fn invalidate_worker_asid(&mut self, vcpu: &mut Self::Vcpu, asid: u16)
    -> Result<(), TrapError>;
    /// Invalidate `asid` on the vCPU an engine runs on.
    fn invalidate_loaded_asid(
        engine: &mut Aarch64EngineCore<Self>,
        asid: u16,
    ) -> Result<(), TrapError>;

    // ── A worker's guest idle entry ─────────────────────────────────────────

    /// Run the worker's vCPU in the guest scheduler's idle frame at `frame_va`
    /// until it leaves for the host.
    fn run_worker_idle_entry(
        &mut self,
        vcpu: &mut Self::Vcpu,
        frame_va: u64,
    ) -> Result<Aarch64Exit, TrapError>;
    /// Take the native-service continuation parked on scheduler slot `slot`.
    fn take_worker_native_service(
        &self,
        slot: carrick_guest_arch::SlotId,
    ) -> Result<Option<Self::NativeService>, TrapError>;
    /// Retire the stage-1 root a terminal resident task left on this vCPU.
    fn retire_terminal_resident_vcpu_root(&self, vcpu: &mut Self::Vcpu) -> Result<(), TrapError>;
    /// Retire the stage-1 root an idle-vCPU root exit left on this vCPU.
    fn retire_idle_root_exit_vcpu_root(&mut self, vcpu: &mut Self::Vcpu) -> Result<(), TrapError>;

    // ── A task's engine state on and off a worker ───────────────────────────

    /// Split the root engine into its task state and its vCPU.
    fn split_initial_task_engine(
        engine: Aarch64EngineCore<Self>,
    ) -> (Aarch64TaskEngineState<Self>, Self::Vcpu);
    /// Load a resident task's state onto the worker `executor` and `vcpu`.
    fn attach_task_engine(
        state: Aarch64TaskEngineState<Self>,
        executor: &mut Self,
        vcpu: Self::Vcpu,
    ) -> Aarch64EngineCore<Self>;
    /// Unload a resident task's state from the worker `executor`.
    fn detach_task_engine(
        engine: Aarch64EngineCore<Self>,
        executor: &mut Self,
    ) -> (Aarch64TaskEngineState<Self>, Self::Vcpu);

    // ── Retiring a detached task (resident state) ───────────────────────────

    fn retire_detached_task_engine(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError>;
    fn retire_detached_task_engine_with_root_proof(
        state: &mut Aarch64TaskEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<
        (
            carrick_hal::FrameInventoryCommit<()>,
            Self::MmRootRetirementProof,
        ),
        TrapError,
    >;
    fn retire_detached_task_shared_root_with_proof(
        state: &mut Aarch64TaskEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    fn settle_detached_task_engine_declined_remainders(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;
    fn retire_detached_exec_predecessor(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;
    fn retire_detached_exec_predecessor_with_root_proof(
        state: &mut Aarch64TaskEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    fn cancel_dormant_task_engine(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;

    // ── Retiring a detached task (task-only state) ──────────────────────────

    fn retire_detached_task_only_engine(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError>;
    fn retire_detached_task_only_engine_with_root_proof(
        state: &Aarch64TaskOnlyEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<
        (
            carrick_hal::FrameInventoryCommit<()>,
            Self::MmRootRetirementProof,
        ),
        TrapError,
    >;
    fn retire_detached_task_only_shared_root_with_proof(
        state: &Aarch64TaskOnlyEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    fn retire_detached_task_only_shared_rootless_capacity(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    fn settle_detached_task_only_engine_declined_remainders(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    fn retire_detached_task_only_exec_predecessor(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    fn retire_detached_task_only_exec_predecessor_with_root_proof(
        state: &Aarch64TaskOnlyEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    fn cancel_dormant_task_only_engine(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
}
