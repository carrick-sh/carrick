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
///
/// The trait is safe to implement. Nothing here is a memory-safety
/// contract: what the runtime relies on after a retirement is carried by
/// values only the carrier can mint, the inventory commit
/// (`carrick_hal::FrameInventoryCommit`) and `Self::MmRootRetirementProof`,
/// not by the call having returned `Ok`.
pub trait Aarch64PersistentCarrier: Aarch64TaskOnlyCarrier + 'static {
    /// The authority a carrier hands its executor factory: it creates each
    /// worker's VM half and vCPU.
    type ExecutorFactoryAuthority: Aarch64ExecutorFactory<Self>;
    /// A parked native-service continuation an idle worker can take.
    type NativeService: Aarch64NativeService;
    /// Proof that a detached task's reusable stage-1 root slot was retired.
    type MmRootRetirementProof: carrick_core::mm::retirement::TerminalRootProof;
    type OwnerToken: Copy + Eq + core::fmt::Debug + Send + Sync + 'static;
    type VcpuIdentity: Copy + Eq + core::fmt::Debug + Send + Sync + 'static;

    /// The in-guest lifecycle policy for running born threads.
    const THREAD_EXECUTORS: carrick_el1_abi::ThreadExecutors;

    // ── Executors ───────────────────────────────────────────────────────────

    /// Take the factory authority from the root engine.
    fn persistent_executor_factory_authority(
        engine: &mut Aarch64EngineCore<Self>,
    ) -> Result<Self::ExecutorFactoryAuthority, TrapError>;
    /// The identity of a worker's vCPU (stable for the worker's life).
    fn persistent_vcpu_identity(vcpu: &Self::Vcpu) -> Self::VcpuIdentity;
    /// The calling host thread's owner token.
    fn current_owner_token() -> Self::OwnerToken;
    /// Encode the identity for the runtime's shared hardware-kick record.
    fn hardware_kick_vcpu_id(vcpu: Self::VcpuIdentity) -> u64;
    /// Encode the owner for the runtime's shared hardware-kick record.
    fn hardware_kick_owner_id(owner: Self::OwnerToken) -> u32;
    /// The hardware kick for the vCPU an engine runs on: the handle, the vCPU
    /// identity and the owner token.
    fn persistent_hardware_kick(
        engine: &Aarch64EngineCore<Self>,
    ) -> (Self::KickHandle, Self::VcpuIdentity, Self::OwnerToken);
    /// The hardware kick for an idle worker's vCPU.
    fn persistent_vcpu_hardware_kick(
        vcpu: &Self::Vcpu,
    ) -> (Self::KickHandle, Self::VcpuIdentity, Self::OwnerToken);
    /// The mailbox slot the engine's vCPU leases, if any.
    fn leased_mailbox_slot(engine: &Aarch64EngineCore<Self>) -> Option<usize>;
    /// The mailbox slot the idle worker's vCPU leases, if any.
    fn worker_mailbox_slot(vcpu: &Self::Vcpu) -> Option<usize>;
    /// Fail the second terminal-root write on this vCPU in the signed witness.
    #[cfg(feature = "test-support")]
    fn fail_terminal_save_second_write_for_test(_vcpu: &mut Self::Vcpu) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }
    /// Record which vCPU drives the scheduler zone slot `slot`.
    fn bind_zone_slot_vcpu(&self, slot: usize, vcpu: Self::VcpuIdentity);
    /// The interrupt target that reschedules `vcpu`.
    fn reschedule_target(&self, vcpu: Self::VcpuIdentity) -> Result<u64, TrapError>;
    /// The carrier's maintenance TTBR, which the guest scheduler switches an
    /// idle vCPU to.
    fn carrier_maintenance_ttbr(&self) -> Result<u64, TrapError>;
    /// Validate that the worker has no loaded task at a boundary.
    fn audit_persistent_executor_idle(&self) -> Result<(), TrapError>;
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

    /// Retire a detached resident task's process mappings and return the
    /// frame inventory commit for the kernel to apply.
    fn retire_detached_task_engine(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError>;
    /// Retire a detached resident task's process mappings and return the
    /// frame inventory commit plus proof that the specified stage-1 root slot was retired.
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
    /// Retire the detached resident task's specified stage-1 root backing.
    /// Return proof that the slot was retired and preserve the shared frame inventory.
    fn retire_detached_task_shared_root_with_proof(
        state: &mut Aarch64TaskEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    /// Settle the detached resident task's declined lease remainders after the
    /// kernel applies its retirement commit. Success settles eligible owners and
    /// leaves referenced leases to their remaining holders.
    fn settle_detached_task_engine_declined_remainders(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;
    /// Consume the detached resident successor's pending exec cleanup. On success,
    /// eligible predecessor mappings were processed for retirement and any shared
    /// projection was dropped without unmapping the shared backing.
    fn retire_detached_exec_predecessor(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;
    /// Process the exec predecessor's pending stage-2 retirement through the
    /// detached resident successor. Return proof that the specified stage-1
    /// root slot was retired.
    fn retire_detached_exec_predecessor_with_root_proof(
        state: &mut Aarch64TaskEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    /// Cancel a dormant resident task. On success, any dormant MM authority
    /// held by its registration has been retired.
    fn cancel_dormant_task_engine(
        state: &mut Aarch64TaskEngineState<Self>,
    ) -> Result<(), TrapError>;

    // ── Retiring a detached task (task-only state) ──────────────────────────

    /// Retire the detached task-only engine's parked process mappings and
    /// return the frame inventory commit for the kernel to apply.
    fn retire_detached_task_only_engine(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<carrick_hal::FrameInventoryCommit<()>, TrapError>;
    /// Retire the detached task-only engine's parked process mappings and return the
    /// frame inventory commit plus proof that the specified stage-1 root slot was retired.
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
    /// Retire the parked task's specified stage-1 root backing.
    /// Return proof that the slot was retired and preserve the shared frame inventory.
    fn retire_detached_task_only_shared_root_with_proof(
        state: &Aarch64TaskOnlyEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    /// Retire the parked task's table capacity when it has no reusable root slot.
    /// On success, the capacity is retired and the shared frame inventory is preserved.
    fn retire_detached_task_only_shared_rootless_capacity(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    /// Settle the parked task's declined lease remainders after the kernel applies
    /// its retirement commit. Success settles eligible owners and leaves referenced
    /// leases to their remaining holders.
    fn settle_detached_task_only_engine_declined_remainders(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    /// Consume the parked successor's pending exec cleanup. On success, eligible
    /// predecessor mappings were processed for retirement and any shared
    /// projection was dropped without unmapping the shared backing.
    fn retire_detached_task_only_exec_predecessor(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
    /// Process the exec predecessor's pending stage-2 retirement through the
    /// parked successor. Return proof that the specified stage-1 root slot
    /// was retired.
    fn retire_detached_task_only_exec_predecessor_with_root_proof(
        state: &Aarch64TaskOnlyEngineState<Self>,
        expected_root_base: u64,
        expected_root_size: u64,
    ) -> Result<Self::MmRootRetirementProof, TrapError>;
    /// Cancel a dormant task-only engine. On success, any dormant MM authority
    /// held by a parked task's registration has been retired.
    fn cancel_dormant_task_only_engine(
        state: &Aarch64TaskOnlyEngineState<Self>,
    ) -> Result<(), TrapError>;
}

/// A native-service ticket an idle worker took from a scheduler slot: the
/// ring's request, which the host serves (carrier work, exec, a host file,
/// entropy, or an object wake) before the slot resumes. Each serving method
/// consumes the ticket and returns the wakes it owes.
///
/// Like [`Aarch64PersistentCarrier`], this replaces the HVF ticket's `pub`
/// methods of the same names; nothing new becomes callable.
pub trait Aarch64NativeService: core::fmt::Debug {
    /// The ring's request.
    fn request(&self) -> carrick_core_abi::service::ServiceRequest;
    /// The scheduler slot the request was taken from.
    fn slot(&self) -> carrick_sched_core::SlotId;
    /// Answer a `CarrierWork` request with its settled reply.
    fn acknowledge_work(
        self,
        reply: carrick_core_abi::service::CarrierWorkReply,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError>;
    /// Prepare an `Exec` request's successor.
    fn prepare_exec(self) -> Result<carrick_sched_core::WakeEffects, TrapError>;
    /// Serve a `HostFile` request.
    fn serve_host_file(self) -> Result<carrick_sched_core::WakeEffects, TrapError>;
    /// Serve an `Entropy` request through `serve`.
    fn serve_entropy(
        self,
        serve: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError>;
    /// Supply any other request, delivering its object wake through `deliver`.
    fn supply(
        self,
        deliver: for<'z> fn(
            &'z carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
            carrick_sched_core::Waker,
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                'z,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ),
    ) -> Result<carrick_sched_core::WakeEffects, TrapError>;
}

/// The executor factory authority's operations the pool needs: one worker's
/// VM half and vCPU per pool seat, and the carrier metadata access the
/// lifecycle publisher maps retained metadata through.
///
/// These replace the HVF authority's `pub` methods of the same names. The
/// authority's other operations (native exec services, guest capture) stay
/// carrier-specific.
pub trait Aarch64ExecutorFactory<V: Aarch64PersistentCarrier>: Clone + Send + Sync {
    /// The carrier metadata access a lifecycle publisher maps through.
    type MetadataAccess: Aarch64CarrierMetadata;
    /// Create one worker's VM half and vCPU.
    fn create_executor_parts(&self) -> Result<(V, V::Vcpu), TrapError>;
    /// The exact carrier region and generation for reservation metadata, if
    /// the carrier publishes one.
    fn reservation_metadata_access(&self) -> Option<Self::MetadataAccess>;
}

/// One carrier generation's EL1 metadata aperture: retained metadata is
/// mapped into it ([`carrick_hal::retained_metadata::RetainedMetadataMapper`])
/// and its dynamic extents are pinned through it
/// ([`carrick_el1_abi::MetadataExtentResolver`]). The shared carrier lifecycle
/// publisher and reservation provider in `carrick-runtime` work over it.
pub trait Aarch64CarrierMetadata:
    carrick_hal::retained_metadata::RetainedMetadataMapper
    + carrick_el1_abi::MetadataExtentResolver
    + Send
    + Sync
    + 'static
{
    /// The carrier's exact grant identity.
    fn carrier_identity(&self) -> core::num::NonZeroU64;
    /// The settlement of guest EL1 COW completions for this carrier's MMs, if
    /// the carrier settles them on the host.
    fn guest_cow_settlement(
        &self,
    ) -> Option<std::sync::Arc<dyn carrick_el1_abi::CowGrantSettlement>>;
    /// The venue this carrier's transfer custody serves private file pages
    /// through.
    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue;
}
