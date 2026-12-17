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

pub use carrick_core_abi::host_file;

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
}

/// Host completion callback for [`RetainedNativeService`]'s object-wait
/// acquisitions.
pub type NativeServiceWakeDelivery = for<'z> fn(
    &'z carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        'z,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
);

/// The host took a bound fault selection out of its request's reply:
/// uncount it on the MM's space entry, then publish the MM's `Selection`
/// edge through the host venue (#3422). An uncounted take is a broken
/// invariant: the fork gate's count no longer covers the replies.
pub fn release_taken_fault_selection(
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    handle: carrick_core_abi::El1MmHandle,
    deliver: NativeServiceWakeDelivery,
) -> Result<(), TrapError> {
    use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};
    let mm = core::num::NonZeroU64::new(handle.mm().raw())
        .ok_or_else(|| TrapError::Hypervisor("native service fault selection MM is zero".into()))?;
    let forward = |zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| deliver(zone, effects);
    zone.release_bound_selection(
        mm,
        SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&forward),
        },
    )
    .map_err(|_| {
        TrapError::Hypervisor(format!(
            "native service took an uncounted fault selection of MM {}",
            mm.get()
        ))
    })
}

/// Classify a native guest fault that reached host fault supply without a
/// selected supply request (`ServiceFaultSupply`): a fault that still awaits
/// supply is a broken ring invariant, while a declined or non-supply fault
/// declines to the guest via `refuse`.
pub fn resolve_unselected_fault_supply<T>(
    fault: carrick_guest_arch::FaultInfo,
    refuse: impl FnOnce() -> Result<T, TrapError>,
) -> Result<T, TrapError> {
    use carrick_core_abi::service::refusal::{ServiceRefusal, unselected_fault_supply_refusal};
    match unselected_fault_supply_refusal(fault) {
        ServiceRefusal::Broken(reason) => Err(TrapError::Hypervisor(format!(
            "native fault supply unselected: {reason:?} at {:#x}",
            fault.address.raw()
        ))),
        ServiceRefusal::Guest(_) => refuse(),
        ServiceRefusal::NotNow(_) | ServiceRefusal::Rerun => Err(TrapError::Hypervisor(format!(
            "unexpected unselected fault supply refusal at {:#x}",
            fault.address.raw()
        ))),
    }
}

struct RetainedServicePin<P, R> {
    cell: core::ptr::NonNull<carrick_core_abi::service::ServiceCell>,
    _pin: Option<P>,
    _region: R,
}

// SAFETY: `_pin` and `_region` retain the underlying storage for the lifetime
// of the pin, and `ServiceCell` synchronizes every access atomically.
unsafe impl<P: Send, R: Send> Send for RetainedServicePin<P, R> {}

impl<P, R> core::ops::Deref for RetainedServicePin<P, R> {
    type Target = carrick_core_abi::service::ServiceCell;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the retained mapping outlives this pin and was validated for
        // alignment and exact member ownership before construction.
        unsafe { self.cell.as_ref() }
    }
}

struct RetainedPayload<P> {
    pointer: core::ptr::NonNull<u8>,
    len: usize,
    _pin: Option<P>,
}

// SAFETY: `_pin` (or the parent `RetainedNativeService`'s retained EL1 region
// for bootstrap metadata) keeps the slice valid until this value drops.
unsafe impl<P: Send> Send for RetainedPayload<P> {}

impl<P> RetainedPayload<P> {
    fn bytes(&self) -> &[u8] {
        // SAFETY: the ring staged this exact owned payload window and parked
        // waiting for the service reply before modifying it.
        unsafe { core::slice::from_raw_parts(self.pointer.as_ptr(), self.len) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the ring staged this exact owned payload window and parked
        // waiting for the service reply before reading it.
        unsafe { core::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
    }
}

enum RetainedServiceReply<P> {
    Fault {
        slot: core::ptr::NonNull<carrick_el1_abi::PortalGrantSlot>,
        _pin: Option<P>,
    },
    Exec {
        manifest: core::ptr::NonNull<carrick_core_abi::service::ExecSuccessorManifest>,
        _pin: Option<P>,
    },
}

// SAFETY: `_pin` (or the parent `RetainedNativeService`'s retained EL1 region
// for bootstrap metadata) keeps the reply storage valid until this value drops.
unsafe impl<P: Send> Send for RetainedServiceReply<P> {}

/// A native-service ticket taken from a stopped ARM slot over a retained EL1
/// region and a carrier metadata-range pinner (`SoftRetainedMetadata` today).
///
/// Implements [`Aarch64NativeService`], so the runtime's shared
/// `finish_native_service` serves `CarrierWork` (including on-demand
/// thread-pool stocking) and `Entropy` through one path, while
/// [`Self::supply_fault`], [`Self::publish_fault_reply`],
/// [`Self::supply_host_file_with_sources`], and [`Self::publish_exec_prepared`]
/// serve `Fault`, `HostFile`, and `Exec` tickets through shared carrier handlers.
///
/// Linear and unforgeable from safe external code:
/// - [`Self::take`] is `unsafe` (`E0133`) and fields are private;
/// - not `Copy` or `Clone`, so every completion consumes `self` once (`E0382`);
/// - [`Self::region`] and [`Self::fault_reply_slot`] borrow `&self`, preventing
///   access across a consuming completion (`E0505`).
///
/// ```compile_fail,E0133
/// use core::num::NonZeroU64;
/// use core::ptr::NonNull;
/// use carrick_aarch64::persistent::RetainedNativeService;
/// use carrick_sched_core::SlotId;
/// fn forge(base: NonNull<u8>) {
///     let _ = RetainedNativeService::<(), ()>::take(
///         base,
///         (),
///         NonZeroU64::MIN,
///         SlotId::new(0),
///         |_, _| {},
///         |_, _, _| Err(carrick_hal::TrapError::Hypervisor(String::new())),
///     );
/// }
/// ```
/// ```compile_fail,E0382
/// use carrick_aarch64::persistent::RetainedNativeService;
/// fn complete_twice(service: RetainedNativeService<(), ()>) {
///     let _ = service.complete_supplied(true);
///     let _ = service.complete_supplied(false);
/// }
/// ```
/// ```compile_fail,E0505
/// use carrick_aarch64::persistent::RetainedNativeService;
/// fn escape_region(service: RetainedNativeService<(), ()>) {
///     let region = service.region();
///     let _ = service.complete_supplied(true);
///     let _ = region;
/// }
/// ```
/// ```compile_fail,E0505
/// use carrick_aarch64::persistent::RetainedNativeService;
/// fn escape_reply_slot(service: RetainedNativeService<(), ()>) {
///     let slot = service.fault_reply_slot();
///     let _ = service.publish_fault_reply(|| Ok(()), |_, _| Ok(true), |_, _| Ok(()));
///     let _ = slot;
/// }
/// ```
#[must_use = "a native service ticket must be completed or refused"]
pub struct RetainedNativeService<P: Send + 'static, R: Send + 'static> {
    region: core::ptr::NonNull<u8>,
    slot: carrick_sched_core::SlotId,
    ticket: carrick_core_abi::service::ServiceTicket<RetainedServicePin<P, R>>,
    fault_selection: Option<carrick_core_abi::service::ServiceFaultSupply>,
    reply: Option<RetainedServiceReply<P>>,
    payload: Option<RetainedPayload<P>>,
    deliver: NativeServiceWakeDelivery,
}

// SAFETY: `region` is retained by `ticket`'s `RetainedServicePin::_region`,
// and all ABI state is synchronized atomically under the zone wait queue.
unsafe impl<P: Send + 'static, R: Send + 'static> Send for RetainedNativeService<P, R> {}

impl<P: Send + 'static, R: Send + 'static> core::fmt::Debug for RetainedNativeService<P, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RetainedNativeService")
            .field("slot", &self.slot)
            .field("request", &self.ticket.request())
            .finish()
    }
}

impl<P: Send + 'static, R: Send + 'static> RetainedNativeService<P, R> {
    /// Take and claim a pending native-service notice from stopped `slot` in
    /// `region`, if one is posted.
    ///
    /// # Safety
    /// `region` must point to a valid, initialized `LINUX_EL1_KERNEL_SIZE`
    /// EL1 region that remains mapped for as long as `region_guard` is alive,
    /// and `slot`'s vCPU must be stopped on the host.
    pub unsafe fn take(
        region: core::ptr::NonNull<u8>,
        region_guard: R,
        carrier: core::num::NonZeroU64,
        slot: carrick_sched_core::SlotId,
        deliver: NativeServiceWakeDelivery,
        pin_range: impl Fn(u64, usize, usize) -> Result<(core::ptr::NonNull<u8>, P), TrapError>,
    ) -> Result<Option<Self>, TrapError> {
        use carrick_core_abi::service::{ServiceCell, ServiceError, ServiceOperation};
        use carrick_el1_abi::{
            CurrentTask, EL1_BOOTSTRAP_METADATA_BASE, EL1_BOOTSTRAP_METADATA_SIZE,
            EL1_CURRENT_TASKS_OFFSET, EL1_REGION_BASE, EL1_STACK_SLOTS, EL1_ZONE_OFFSET,
            ThreadControlSlot, ZoneTables,
        };
        use carrick_sched_core::ShortLockSpin;
        use carrick_sched_core::object_wait::ObjectWaitKey;

        let slot_index = slot.index();
        if slot_index >= EL1_STACK_SLOTS as usize {
            return Err(TrapError::Hypervisor(format!(
                "retained native service slot {slot_index} exceeds EL1_STACK_SLOTS"
            )));
        }
        // SAFETY: caller guarantees `region` covers `LINUX_EL1_KERNEL_SIZE`
        // with initialized ABI tables and `slot_index < EL1_STACK_SLOTS`.
        let task = unsafe {
            &*region
                .as_ptr()
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>()
                .add(slot_index)
        };
        // SAFETY: `EL1_ZONE_OFFSET` holds the initialized `ZoneTables`.
        let zone = unsafe {
            &*region
                .as_ptr()
                .add(EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>()
        };
        let Some(selector) = task
            .service_notice
            .take()
            .map_err(|_| TrapError::Hypervisor("retained native service notice busy".into()))?
        else {
            return Ok(None);
        };
        let miss = |reason: &'static str| {
            TrapError::Hypervisor(format!(
                "retained native service intake failed for record {}:{} seq {}: {reason}",
                selector.record.id.raw(),
                selector.record.incarnation,
                selector.sequence,
            ))
        };
        let key = ObjectWaitKey::native_service(selector.record)
            .ok_or_else(|| miss("invalid native-service wait key"))?;
        let deliver_wake = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| deliver(owned.zone(), owned);
        let queue = zone
            .object_wait(key, &ShortLockSpin, &deliver_wake)
            .map_err(|_| miss("native-service wait queue unavailable"))?;
        let identity = queue
            .native_service_member(selector.record)
            .ok_or_else(|| miss("native-service member absent"))?;
        if identity.generation != selector.execution.raw() {
            return Err(miss("native-service execution generation changed"));
        }
        drop(queue);

        let resolve_range = |address: u64,
                             len: usize,
                             alignment: usize|
         -> Result<(core::ptr::NonNull<u8>, Option<P>), TrapError> {
            let end = address
                .checked_add(u64::try_from(len).map_err(|_| miss("metadata range overflow"))?)
                .ok_or_else(|| miss("metadata range overflow"))?;
            let bootstrap_end = EL1_BOOTSTRAP_METADATA_BASE + EL1_BOOTSTRAP_METADATA_SIZE;
            if address >= EL1_BOOTSTRAP_METADATA_BASE && end <= bootstrap_end {
                let offset = usize::try_from(address - EL1_REGION_BASE)
                    .map_err(|_| miss("bootstrap metadata offset overflow"))?;
                // SAFETY: `address..end` lies inside the bootstrap metadata
                // window of `region`.
                let ptr = unsafe { region.as_ptr().add(offset) };
                if !(ptr as usize).is_multiple_of(alignment) {
                    return Err(miss("bootstrap metadata alignment mismatch"));
                }
                let ptr = core::ptr::NonNull::new(ptr)
                    .ok_or_else(|| miss("bootstrap metadata null pointer"))?;
                return Ok((ptr, None));
            }
            let (ptr, pin) = pin_range(address, len, alignment)?;
            Ok((ptr, Some(pin)))
        };

        let (control_ptr, control_pin) = resolve_range(
            identity.control_slot,
            core::mem::size_of::<ThreadControlSlot>(),
            core::mem::align_of::<ThreadControlSlot>(),
        )?;
        // SAFETY: `control_ptr` is aligned and pinned for a complete
        // `ThreadControlSlot`; its atomic fields are revalidated below under
        // the native-service wait queue.
        let control = unsafe { control_ptr.cast::<ThreadControlSlot>().as_ref() };
        let queue = zone
            .object_wait(key, &ShortLockSpin, &deliver_wake)
            .map_err(|_| miss("native-service claim queue unavailable"))?;
        if queue.native_service_member(selector.record) != Some(identity)
            || control.zone_record() != Some(selector.record)
            || !control.native_signal_owner()
        {
            drop(queue);
            return Err(miss("native-service control owner changed"));
        }
        let pin = RetainedServicePin {
            cell: core::ptr::NonNull::from(&control.service),
            _pin: control_pin,
            _region: region_guard,
        };
        // SAFETY: exact member and control identity were revalidated under the
        // queue lock above, and `pin` retains the control storage and region.
        let ticket = unsafe { ServiceCell::claim_notice(pin, selector, carrier, identity) };
        drop(queue);
        let mut ticket = match ticket {
            Ok(ticket) => ticket,
            Err(ServiceError::Stale) => return Err(miss("native-service cell rejected selector")),
            Err(_) => return Err(miss("native-service cell claim refused")),
        };
        let reply = if let Some(address) = ticket.reply_address() {
            match ticket.request().operation {
                ServiceOperation::Fault(_) => {
                    let (pointer, pin) = resolve_range(
                        address.raw(),
                        core::mem::size_of::<carrick_el1_abi::PortalGrantSlot>(),
                        core::mem::align_of::<carrick_el1_abi::PortalGrantSlot>(),
                    )?;
                    Some(RetainedServiceReply::Fault {
                        slot: pointer.cast::<carrick_el1_abi::PortalGrantSlot>(),
                        _pin: pin,
                    })
                }
                ServiceOperation::Exec { .. } => {
                    let (pointer, pin) = resolve_range(
                        address.raw(),
                        core::mem::size_of::<carrick_core_abi::service::ExecSuccessorManifest>(),
                        core::mem::align_of::<carrick_core_abi::service::ExecSuccessorManifest>(),
                    )?;
                    Some(RetainedServiceReply::Exec {
                        manifest: pointer
                            .cast::<carrick_core_abi::service::ExecSuccessorManifest>(),
                        _pin: pin,
                    })
                }
                _ => {
                    return Err(miss(
                        "unexpected reply address for native service operation",
                    ));
                }
            }
        } else {
            None
        };
        let fault_selection = if matches!(ticket.request().operation, ServiceOperation::Fault(_)) {
            let selection_slot = match &reply {
                // SAFETY: `resolve_range` pinned a complete aligned
                // `PortalGrantSlot`, retained by `reply` through the lifetime
                // of this ticket.
                Some(RetainedServiceReply::Fault { slot, .. }) => Some(unsafe { slot.as_ref() }),
                _ => None,
            };
            let selection = ticket
                .take_fault_selection(selection_slot)
                .map_err(|error| {
                    TrapError::Hypervisor(format!(
                        "retained native service fault selection refused ({error:?}) slot={} request={:?}",
                        slot.raw(),
                        ticket.request(),
                    ))
                })?;
            if selection.is_some() {
                release_taken_fault_selection(zone, ticket.request().identity.birth.mm, deliver)?;
            }
            selection
        } else {
            None
        };
        let payload = match ticket.request().operation {
            ServiceOperation::Entropy { payload } => {
                let len = usize::try_from(payload.length().raw())
                    .map_err(|_| miss("entropy payload length overflow"))?;
                let (pointer, pin) = resolve_range(payload.address().raw(), len, 1)?;
                Some(RetainedPayload {
                    pointer,
                    len,
                    _pin: pin,
                })
            }
            ServiceOperation::HostFile { payload, .. } => {
                let len = usize::try_from(payload.length().raw())
                    .map_err(|_| miss("host-file payload length overflow"))?;
                let (pointer, pin) = resolve_range(payload.address().raw(), len, 1)?;
                Some(RetainedPayload {
                    pointer,
                    len,
                    _pin: pin,
                })
            }
            ServiceOperation::Exec { payload, .. } => {
                let len = usize::try_from(payload.length().raw())
                    .map_err(|_| miss("exec payload length overflow"))?;
                let (pointer, pin) = resolve_range(payload.address().raw(), len, 1)?;
                Some(RetainedPayload {
                    pointer,
                    len,
                    _pin: pin,
                })
            }
            _ => None,
        };
        Ok(Some(Self {
            region,
            slot,
            ticket,
            fault_selection,
            reply,
            payload,
            deliver,
        }))
    }

    /// The bound fault supply selection taken from the request's reply slot at
    /// intake, if any.
    pub fn fault_selection(&self) -> Option<carrick_core_abi::service::ServiceFaultSupply> {
        self.fault_selection
    }

    /// Borrow the retained EL1 ABI region for the lifetime of this service.
    pub fn region(&self) -> Option<crate::stopped_abi::RetainedAbiRegion<'_>> {
        // SAFETY: `self.ticket` retains the EL1 region guard covering
        // `EL1_REGION_SIZE` bytes for the lifetime of `self`.
        unsafe {
            crate::stopped_abi::RetainedAbiRegion::new(
                self.region.as_ptr(),
                carrick_el1_abi::EL1_REGION_SIZE as usize,
            )
        }
    }

    /// The retained `PortalGrantSlot` reply for a `ServiceOperation::Fault`
    /// ticket, if one was pinned at intake.
    pub fn fault_reply_slot(&self) -> Option<&carrick_el1_abi::PortalGrantSlot> {
        match &self.reply {
            // SAFETY: intake resolved and pinned a complete aligned
            // `PortalGrantSlot`, retained by `self.reply` for `&self`.
            Some(RetainedServiceReply::Fault { slot, .. }) => Some(unsafe { slot.as_ref() }),
            _ => None,
        }
    }

    /// The ring-owned exec payload slice for a `ServiceOperation::Exec` ticket.
    ///
    /// Borrows `&self`, so the slice cannot outlive a consuming completion:
    /// ```compile_fail,E0505
    /// use carrick_aarch64::persistent::RetainedNativeService;
    /// fn escape_payload(service: RetainedNativeService<(), ()>) {
    ///     let payload = service.exec_payload();
    ///     let _ = service.refuse();
    ///     let _ = payload;
    /// }
    /// ```
    pub fn exec_payload(&self) -> Option<&[u8]> {
        matches!(
            self.request().operation,
            carrick_core_abi::service::ServiceOperation::Exec { .. }
        )
        .then(|| self.payload.as_ref().map(RetainedPayload::bytes))
        .flatten()
    }

    /// Read the proposed `(successor_mm, root_generation)` from the retained
    /// `ExecSuccessorManifest` reply of a `ServiceOperation::Exec` ticket.
    pub fn exec_manifest_proposal(
        &self,
    ) -> Option<(carrick_el1_abi::ReservationMm, core::num::NonZeroU64)> {
        let RetainedServiceReply::Exec { manifest, .. } = self.reply.as_ref()? else {
            return None;
        };
        // SAFETY: intake resolved and pinned the complete aligned
        // `ExecSuccessorManifest`, retained until ticket completion.
        unsafe { manifest.as_ref() }.proposal(self.request().identity)
    }

    /// Complete the service with `supplied` (`true` = supplied/rerun,
    /// `false` = refused without venue refusal counter).
    pub fn complete_supplied(
        self,
        supplied: bool,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.finish(supplied)
    }

    /// Complete the service by transferring the continuation to an exact-MM
    /// owner-wait cause and revision.
    pub fn complete_wait(
        self,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.finish_wait(wait)
    }

    /// Complete a `ServiceOperation::Fault` service with a backing-fault
    /// verdict (EOF / inaccessible host source -> SIGBUS in the ring).
    pub fn complete_backing_fault(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.finish_with(|ticket| ticket.complete_backing_fault().map_err(|(err, _)| err))
    }

    /// Complete a `ServiceOperation::Exec` service with a Linux errno failure
    /// code, recording a carrier venue refusal for `ENOSYS` (38).
    pub fn complete_exec_failure(
        self,
        failure: carrick_core_abi::service::ServiceFailureCode,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        if failure.raw() == 38
            && let carrick_core_abi::service::ServiceOperation::Exec { payload, .. } =
                self.request().operation
        {
            self.record_venue_refusal(payload.ordinal());
        }
        self.finish_with(|ticket| ticket.complete_failure(failure).map_err(|(err, _)| err))
    }

    /// Atomically publish a staged fault reply transaction into this ticket's
    /// pinned `PortalGrantSlot` under the strict lock order
    /// (`acquire_offer_guard` -> native-service wait queue).
    ///
    /// Cancellation or refusal before delivery drops the wait queue first so
    /// `on_cancel` settles physical/table rollback outside the queue while the
    /// ticket still keeps the cell BUSY and the reply slot pinned.
    pub fn publish_fault_reply<Guard>(
        self,
        acquire_offer_guard: impl FnOnce() -> Result<Guard, TrapError>,
        offer: impl FnOnce(&mut Guard, &carrick_el1_abi::PortalGrantSlot) -> Result<bool, TrapError>,
        on_cancel: impl FnOnce(Guard, &carrick_el1_abi::PortalGrantSlot) -> Result<(), TrapError>,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        use carrick_core_abi::service::PreparedDeliveryError;
        use carrick_el1_abi::{EL1_ZONE_OFFSET, ZoneTables};
        use carrick_sched_core::ShortLockSpin;
        use carrick_sched_core::object_wait::ObjectWaitKey;

        let Some(RetainedServiceReply::Fault {
            slot: reply_ptr,
            _pin: _reply_pin,
        }) = self.reply
        else {
            return Err(TrapError::Hypervisor(
                "retained native service missing fault reply slot".into(),
            ));
        };
        let key = ObjectWaitKey::native_service(self.ticket.request().identity.birth.record)
            .ok_or_else(|| TrapError::Hypervisor("retained native service lost wait key".into()))?;
        let deliver = self.deliver;
        let deliver_wake = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| deliver(owned.zone(), owned);
        // SAFETY: `self.ticket` retains the region guard for this call, and
        // `_reply_pin` (or the region guard) retains `reply_ptr`.
        let zone = unsafe {
            &*self
                .region
                .as_ptr()
                .add(EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>()
        };
        // SAFETY: retained aligned `PortalGrantSlot` owned by this ticket.
        let reply = unsafe { reply_ptr.as_ref() };

        // Lock order: host guard before guest queue, never inverted.
        let mut guard = acquire_offer_guard()?;
        let Ok(queue) = zone.object_wait(key, &ShortLockSpin, &deliver_wake) else {
            let _ = on_cancel(guard, reply);
            return Err(TrapError::Hypervisor(
                "retained native service queue unavailable".into(),
            ));
        };
        let mut offer_error: Option<TrapError> = None;
        let delivery = self
            .ticket
            .publish_prepared((), |()| match offer(&mut guard, reply) {
                Ok(true) => Ok(()),
                Ok(false) => Err(()),
                Err(error) => {
                    offer_error = Some(error);
                    Err(())
                }
            });
        let queue = match delivery {
            Ok(()) => {
                drop(guard);
                queue
            }
            Err((reason, ticket, ())) => {
                drop(queue);
                // Ticket still holds BUSY and `_reply_pin` still holds `reply`
                // while `on_cancel` settles rollback outside the queue lock.
                on_cancel(guard, reply)?;
                if let Some(error) = offer_error {
                    return Err(error);
                }
                if !matches!(
                    reason,
                    PreparedDeliveryError::Cancelled | PreparedDeliveryError::Refused
                ) {
                    return Err(TrapError::Hypervisor(
                        "retained native service fault publish stale".into(),
                    ));
                }
                let queue = zone
                    .object_wait(key, &ShortLockSpin, &deliver_wake)
                    .map_err(|_| {
                        TrapError::Hypervisor(
                            "retained native service cancel queue unavailable".into(),
                        )
                    })?;
                ticket.complete(false).map_err(|_| {
                    TrapError::Hypervisor("retained native service cancel ack stale".into())
                })?;
                queue
            }
        };
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue
            .notify_object(self.slot, &mut effects)
            .map_err(|_| TrapError::Hypervisor("retained native service notify refused".into()))?;
        Ok(effects)
    }

    /// Seal and publish one prepared native exec successor into this ticket's
    /// pinned `ExecSuccessorManifest`, invoking `on_cancel` if the ring
    /// cancelled the request before delivery (after `on_seal` succeeded).
    ///
    /// Consumes `self` linearly; external code cannot publish twice:
    /// ```compile_fail,E0382
    /// use core::num::NonZeroU64;
    /// use carrick_aarch64::persistent::RetainedNativeService;
    /// use carrick_core_abi::service::{ExecAdoptionReceipt, ExecSuccessorBacking, ExecSuccessorEntry};
    /// use carrick_el1_abi::ReservationMm;
    /// fn publish_twice(
    ///     service: RetainedNativeService<(), ()>,
    ///     receipt: ExecAdoptionReceipt,
    ///     mm: ReservationMm,
    ///     gen: NonZeroU64,
    ///     backing: ExecSuccessorBacking,
    ///     entry: ExecSuccessorEntry,
    /// ) {
    ///     let _ = service.publish_exec_prepared(receipt, mm, gen, backing, entry, || Ok(()), || {});
    ///     let _ = service.publish_exec_prepared(receipt, mm, gen, backing, entry, || Ok(()), || {});
    /// }
    /// ```
    pub fn publish_exec_prepared(
        self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        successor_mm: carrick_el1_abi::ReservationMm,
        root_generation: core::num::NonZeroU64,
        backing: carrick_core_abi::service::ExecSuccessorBacking,
        entry: carrick_core_abi::service::ExecSuccessorEntry,
        on_seal: impl FnOnce() -> Result<(), TrapError>,
        on_cancel: impl FnOnce(),
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        let request = self.request();
        let Some(RetainedServiceReply::Exec {
            manifest,
            _pin: reply_pin,
        }) = self.reply
        else {
            return Err(TrapError::Hypervisor(
                "retained native service missing exec manifest reply".into(),
            ));
        };
        let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(
            request.identity.birth.record,
        )
        .ok_or_else(|| TrapError::Hypervisor("retained native service lost wait key".into()))?;
        // SAFETY: intake resolved and pinned the complete aligned manifest;
        // `reply_pin` keeps any dynamic metadata extent alive through the
        // sealed write below.
        let sealed = unsafe { manifest.as_ref() }
            .seal(request.identity, receipt, backing, entry)
            .filter(|sealed| {
                sealed.open(request.identity, receipt).is_some_and(|view| {
                    view.successor_mm == successor_mm && view.root_generation == root_generation
                })
            })
            .ok_or_else(|| {
                TrapError::Hypervisor(
                    "retained native service refused to seal exec manifest".into(),
                )
            })?;
        on_seal()?;
        let region = self.region;
        let slot = self.slot;
        let deliver = self.deliver;
        let ticket = self.ticket;
        let deliver_wake = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| deliver(owned.zone(), owned);
        // SAFETY: `ticket` retains the region guard for the duration of this call.
        let zone = unsafe {
            &*region
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let Ok(queue) = zone.object_wait(key, &carrick_sched_core::ShortLockSpin, &deliver_wake)
        else {
            on_cancel();
            return Err(TrapError::Hypervisor(
                "retained native service exec queue unavailable".into(),
            ));
        };
        let delivery = ticket.publish_exec_prepared(receipt, (), |_, ()| {
            // SAFETY: `reply_pin` (or the retained EL1 region for bootstrap
            // metadata) keeps the aligned manifest mapped until this write
            // finishes.
            unsafe { manifest.as_ptr().write(sealed) };
        });
        drop(reply_pin);
        let queue = match delivery {
            Ok(()) => queue,
            Err((_, ticket, ())) => {
                drop(queue);
                if let carrick_core_abi::service::ServiceOperation::Exec { payload, .. } =
                    request.operation
                {
                    // SAFETY: `ticket` retains the region guard covering `Counters`.
                    let counters = unsafe {
                        &*region
                            .as_ptr()
                            .add(carrick_el1_abi::EL1_COUNTERS_OFFSET as usize)
                            .cast::<carrick_el1_abi::Counters>()
                    };
                    counters.record_refusal(
                        payload.ordinal(),
                        request.identity.birth.origin,
                        carrick_el1_abi::RefusalVenue::Carrier,
                    );
                }
                on_cancel();
                let queue = zone
                    .object_wait(key, &carrick_sched_core::ShortLockSpin, &deliver_wake)
                    .map_err(|_| {
                        TrapError::Hypervisor(
                            "retained native service exec cancel queue unavailable".into(),
                        )
                    })?;
                ticket.complete(false).map_err(|_| {
                    TrapError::Hypervisor("retained native service exec cancel ack stale".into())
                })?;
                queue
            }
        };
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue
            .notify_object(slot, &mut effects)
            .map_err(|_| TrapError::Hypervisor("retained native service notify refused".into()))?;
        Ok(effects)
    }

    fn record_venue_refusal(&self, ordinal: carrick_guest_arch::NativeOrdinal) {
        // SAFETY: `self.ticket` retains the EL1 region guard covering
        // `EL1_COUNTERS_OFFSET`.
        let counters = unsafe {
            &*self
                .region
                .as_ptr()
                .add(carrick_el1_abi::EL1_COUNTERS_OFFSET as usize)
                .cast::<carrick_el1_abi::Counters>()
        };
        counters.record_refusal(
            ordinal,
            self.request().identity.birth.origin,
            carrick_el1_abi::RefusalVenue::Carrier,
        );
    }

    /// Refuse an unsupported native service to its ring owner, recording a
    /// carrier refusal count for any syscall crossing.
    pub fn refuse(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        let ordinal = match self.request().operation {
            carrick_core_abi::service::ServiceOperation::Crossing { ordinal } => Some(ordinal),
            carrick_core_abi::service::ServiceOperation::Exec { payload, .. } => {
                Some(payload.ordinal())
            }
            carrick_core_abi::service::ServiceOperation::HostFile { payload, .. } => {
                Some(payload.ordinal())
            }
            _ => None,
        };
        if let Some(ordinal) = ordinal {
            self.record_venue_refusal(ordinal);
        }
        self.finish(false)
    }

    /// Serve a `ServiceOperation::Fault` ticket through `serve` when a fault
    /// selection was taken, or classify an unselected fault through the shared
    /// [`resolve_unselected_fault_supply`] rule (broken invariant vs guest
    /// refusal).
    pub fn supply_fault(
        self,
        serve: impl FnOnce(
            carrick_guest_arch::FaultInfo,
            carrick_core_abi::service::ServiceFaultSupply,
        ) -> Result<bool, TrapError>,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        let carrick_core_abi::service::ServiceOperation::Fault(fault) = self.request().operation
        else {
            return Err(TrapError::Hypervisor(
                "retained native service rejected supply_fault on non-Fault".into(),
            ));
        };
        let Some(selection) = self.fault_selection else {
            return resolve_unselected_fault_supply(fault, || self.refuse());
        };
        let supplied = serve(fault, selection)?;
        self.finish(supplied)
    }

    /// Serve a `ServiceOperation::HostFile` ticket through `serve`, writing its
    /// reply in place before notifying the waiting ring member. A
    /// `HostReadyWait` reply completes as an owner-wait so the member parks on
    /// its own host-readiness queue; a refusal or unsupported source reply
    /// records a carrier refusal count and completes as `Refused`.
    pub fn supply_host_file<Cap>(
        self,
        resolve_capability: impl FnOnce(carrick_core_abi::service::ExecCapabilityId) -> Option<Cap>,
        serve: impl FnOnce(
            Cap,
            carrick_core_abi::service::ServiceRequest,
            &mut [u8],
        ) -> Result<
            carrick_hal::fork_stock::NativeHostFileReply,
            carrick_hal::fork_stock::NativeHostFileRefused,
        >,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.supply_host_file_with_sources(
            resolve_capability,
            |_| None,
            || None,
            |cap, request, record, _| serve(cap, request, record),
        )
    }

    /// Serve a `ServiceOperation::HostFile` ticket with typed capability
    /// authentication and live descendant `ForkHostBackingCustody` admission
    /// (handling `Readlinkat` `/proc/self/exe` and `MapPrivate` private-file
    /// source retention + failure rollback, matching HVF's
    /// `NativeService::serve_host_file`).
    ///
    /// Authenticates `capability` via `resolve_capability` and (for
    /// `ServiceOrigin::Descendant`) live child custody + `prepare_private_mapping`
    /// BEFORE invoking `serve`: a foreign capability, unparseable record, or
    /// stale/quarantined descendant is refused without invoking `serve` or
    /// mutating source custody (#4145 P0-7).
    ///
    /// Consumes `self` linearly; external code cannot serve the same ticket twice:
    /// ```compile_fail,E0382
    /// use carrick_aarch64::persistent::RetainedNativeService;
    /// fn serve_twice(service: RetainedNativeService<(), ()>) {
    ///     let _ = service.supply_host_file_with_sources(|_| Some(()), |_| Some(()), || None, |_, _, _, _| Ok((0, None)));
    ///     let _ = service.supply_host_file_with_sources(|_| Some(()), |_| Some(()), || None, |_, _, _, _| Ok((0, None)));
    /// }
    /// ```
    pub fn supply_host_file_with_sources<Cap>(
        mut self,
        resolve_capability: impl FnOnce(carrick_core_abi::service::ExecCapabilityId) -> Option<Cap>,
        mut with_sources: impl FnMut(
            &mut dyn FnMut(&mut carrick_hal::fork_stock::ForkHostBackingCustody),
        ) -> Option<()>,
        authenticate_vfork_borrower: impl FnOnce() -> Option<
            carrick_hal::fork_stock::LiveVforkRootBorrower,
        >,
        serve: impl FnOnce(
            Cap,
            carrick_core_abi::service::ServiceRequest,
            &mut [u8],
            Option<std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        ) -> Result<
            carrick_hal::fork_stock::NativeHostFileReply,
            carrick_hal::fork_stock::NativeHostFileRefused,
        >,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        let request = self.request();
        let carrick_core_abi::service::ServiceOperation::HostFile { capability, .. } =
            request.operation
        else {
            return Err(TrapError::Hypervisor(
                "retained native service rejected supply_host_file on non-HostFile".into(),
            ));
        };
        let Some(capability_authority) = resolve_capability(capability) else {
            return self.refuse();
        };
        let payload = self.payload.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("retained native service missing host-file payload".into())
        })?;
        let Ok(operation) =
            carrick_core_abi::host_file::HostFileRequestView::parse(payload.bytes_mut())
                .map(|view| view.header().op)
        else {
            return self.refuse();
        };
        let is_descendant = matches!(
            request.identity.birth.origin,
            carrick_core_abi::service::ServiceOrigin::Descendant
        );
        let mut vfork_auth = Some(authenticate_vfork_borrower);
        let mut verify_vfork_borrower = || -> bool {
            let Some(borrower) = carrick_el1_abi::VforkBorrower::of(request.identity.birth.process)
            else {
                return false;
            };
            vfork_auth
                .take()
                .and_then(|auth| auth())
                .is_some_and(|proof| proof.verify(request.identity.birth.mm, borrower))
        };
        let executable = if is_descendant {
            match operation {
                carrick_core_abi::host_file::HostFileOp::Readlinkat => {
                    let mut found = None;
                    if with_sources(&mut |sources| {
                        found = sources.executable();
                    })
                    .is_none()
                        && !verify_vfork_borrower()
                    {
                        return self.refuse();
                    }
                    found
                }
                carrick_core_abi::host_file::HostFileOp::MapPrivate => {
                    let mut admitted = None;
                    let bytes = payload.bytes_mut();
                    if with_sources(&mut |sources| {
                        admitted = Some(sources.prepare_private_mapping(bytes));
                    })
                    .is_none()
                    {
                        return self.refuse();
                    }
                    match admitted {
                        Some(Err(_)) | None => return self.refuse(),
                        Some(Ok(false)) => return self.finish(true),
                        Some(Ok(true)) => None,
                    }
                }
                _ => {
                    if with_sources(&mut |_| ()).is_none() && !verify_vfork_borrower() {
                        return self.refuse();
                    }
                    None
                }
            }
        } else {
            None
        };
        match serve(
            capability_authority,
            request,
            payload.bytes_mut(),
            executable,
        ) {
            Ok(carrick_hal::fork_stock::NativeHostFileReply::Replied(None)) => self.finish(true),
            Ok(reply @ carrick_hal::fork_stock::NativeHostFileReply::HostReadyWait { .. }) => {
                let wait = reply.owner_wait(request.identity.birth.mm).ok_or_else(|| {
                    TrapError::Hypervisor(
                        "retained native service host-file wait rejected by owner".into(),
                    )
                })?;
                self.finish_wait(wait)
            }
            Ok(carrick_hal::fork_stock::NativeHostFileReply::Replied(Some(source))) => {
                let identity = source.identity();
                let mut source_slot = Some(source);
                let inherited = with_sources(&mut |sources| {
                    if let Some(source) = source_slot.take() {
                        sources.inherit(source);
                    }
                });
                if inherited.is_none() || source_slot.is_some() {
                    return self.refuse();
                }
                let finished = self.finish(true);
                if finished.is_err() {
                    let _ = with_sources(&mut |sources| {
                        sources.release(identity.handle(), identity.generation());
                    });
                }
                finished
            }
            Err(carrick_hal::fork_stock::NativeHostFileRefused) => self.refuse(),
        }
    }

    fn finish(self, supplied: bool) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.finish_with(|ticket| ticket.complete(supplied).map_err(|(err, _)| err))
    }

    fn finish_wait(
        self,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        self.finish_with(|ticket| ticket.complete_wait(wait).map_err(|(err, _)| err))
    }

    fn finish_with(
        self,
        complete: impl FnOnce(
            carrick_core_abi::service::ServiceTicket<RetainedServicePin<P, R>>,
        ) -> Result<(), carrick_core_abi::service::ServiceError>,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        use carrick_el1_abi::{EL1_ZONE_OFFSET, ZoneTables};
        use carrick_sched_core::ShortLockSpin;
        use carrick_sched_core::object_wait::ObjectWaitKey;

        // SAFETY: `self.ticket` retains the region guard for the duration of
        // this call.
        let zone = unsafe {
            &*self
                .region
                .as_ptr()
                .add(EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>()
        };
        let key = ObjectWaitKey::native_service(self.ticket.request().identity.birth.record)
            .ok_or_else(|| TrapError::Hypervisor("retained native service lost wait key".into()))?;
        let deliver = self.deliver;
        let deliver_wake = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| deliver(owned.zone(), owned);
        let queue = zone
            .object_wait(key, &ShortLockSpin, &deliver_wake)
            .map_err(|_| {
                TrapError::Hypervisor("retained native service queue unavailable".into())
            })?;
        complete(self.ticket)
            .map_err(|_| TrapError::Hypervisor("retained native service ticket stale".into()))?;
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue
            .notify_object(self.slot, &mut effects)
            .map_err(|_| TrapError::Hypervisor("retained native service notify refused".into()))?;
        Ok(effects)
    }
}

impl<P: Send + 'static, R: Send + 'static> Aarch64NativeService for RetainedNativeService<P, R> {
    fn request(&self) -> carrick_core_abi::service::ServiceRequest {
        self.ticket.request()
    }

    fn slot(&self) -> carrick_sched_core::SlotId {
        self.slot
    }

    fn acknowledge_work(
        self,
        reply: carrick_core_abi::service::CarrierWorkReply,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        let carrick_core_abi::service::ServiceOperation::CarrierWork { demand, .. } =
            self.request().operation
        else {
            return Err(TrapError::Hypervisor(
                "retained native service rejected acknowledge_work on non-CarrierWork".into(),
            ));
        };
        let supplied = reply.supplied_for(demand).ok_or_else(|| {
            TrapError::Hypervisor(format!(
                "retained native service rejected reply {reply:?} for demand {demand:?}"
            ))
        })?;
        self.finish(supplied)
    }

    fn prepare_exec(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        Err(TrapError::Hypervisor(
            "retained native service does not serve Exec".into(),
        ))
    }

    fn serve_host_file(self) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        Err(TrapError::Hypervisor(
            "retained native service does not serve HostFile".into(),
        ))
    }

    fn serve_entropy(
        mut self,
        serve: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        if !matches!(
            self.request().operation,
            carrick_core_abi::service::ServiceOperation::Entropy { .. }
        ) {
            return Err(TrapError::Hypervisor(
                "retained native service rejected serve_entropy on non-Entropy".into(),
            ));
        }
        let payload = self.payload.as_mut().ok_or_else(|| {
            TrapError::Hypervisor("retained native service missing entropy payload".into())
        })?;
        if !serve(payload.bytes_mut()) {
            return Err(TrapError::Hypervisor(
                "retained native service entropy provider refused".into(),
            ));
        }
        self.finish(true)
    }

    fn supply(
        self,
        _deliver: for<'z> fn(
            &'z carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
            carrick_sched_core::Waker,
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                'z,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ),
    ) -> Result<carrick_sched_core::WakeEffects, TrapError> {
        match self.request().operation {
            carrick_core_abi::service::ServiceOperation::Fault(fault)
                if self.fault_selection.is_none() =>
            {
                resolve_unselected_fault_supply(fault, || self.refuse())
            }
            carrick_core_abi::service::ServiceOperation::Crossing { .. }
            | carrick_core_abi::service::ServiceOperation::Exception(_) => self.refuse(),
            operation => Err(TrapError::Hypervisor(format!(
                "retained native service does not serve {operation:?}"
            ))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod retained_native_service_tests {
    use core::num::{NonZeroI32, NonZeroU64};
    use core::ptr::NonNull;

    use carrick_core_abi::service::{
        CarrierDemand, CarrierWorkReply, ServiceBirth, ServiceOperation, ServiceOrigin,
        ServiceResult, entropy::EntropyPayloadDescriptor,
    };
    use carrick_el1_abi::{
        BlockedMask, CurrentTask, EL1_BOOTSTRAP_METADATA_BASE, EL1_CURRENT_TASKS_OFFSET,
        EL1_REGION_BASE, EL1_ZONE_OFFSET, El1MmHandle, EntryThreadGeneration, SnapshotGeneration,
        ThreadControlSlot, ZoneTables,
    };
    use carrick_guest_arch::{GuestLen, GuestVa};
    use carrick_sched_core::object_wait::{ObjectWaitKey, OwnerEntry};
    use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
    use carrick_sched_core::{ShortLockSpin, SlotId, ThreadIdentity};

    use super::{Aarch64NativeService as _, RetainedNativeService};

    fn noop_deliver(
        _zone: &ZoneTables,
        owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ) {
        let _ = owned.into_parts();
    }

    fn setup_service_fixture(
        operation: ServiceOperation,
    ) -> (
        carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        carrick_core_abi::service::ServiceRequest,
        NonNull<ThreadControlSlot>,
    ) {
        setup_service_fixture_with_origin(operation, ServiceOrigin::Initial)
    }

    fn setup_service_fixture_with_origin(
        operation: ServiceOperation,
        origin: ServiceOrigin,
    ) -> (
        carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        carrick_core_abi::service::ServiceRequest,
        NonNull<ThreadControlSlot>,
    ) {
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let base = region.as_mut_ptr();
        let control_offset = (EL1_BOOTSTRAP_METADATA_BASE - EL1_REGION_BASE) as usize;
        let control_va = EL1_BOOTSTRAP_METADATA_BASE;
        // SAFETY: `TestEl1Region` is zero-initialized and covers all EL1 ABI
        // tables including `EL1_ZONE_OFFSET`, `EL1_CURRENT_TASKS_OFFSET`, and
        // `EL1_BOOTSTRAP_METADATA_BASE` with aligned storage.
        let zone = unsafe { &*(base.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>()) };
        let task = unsafe {
            &*(base
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>())
        };
        let control_ptr =
            NonNull::new(unsafe { base.add(control_offset).cast::<ThreadControlSlot>() }).unwrap();
        let control = unsafe { control_ptr.as_ref() };

        let generation = NonZeroU64::new(7).unwrap();
        let identity = ThreadIdentity {
            tid: 101,
            serial: generation.get(),
            mm: 1,
            generation: SnapshotGeneration::INITIAL.raw(),
            control_slot: control_va,
            ..Default::default()
        };
        let record_id = zone.alloc_record(identity).unwrap();
        let record = zone.record_ref(record_id);
        assert!(zone.mark_native_owned(record_id));
        let key = ObjectWaitKey::native_service(record).unwrap();
        zone.bind_object_wait(key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        // SAFETY: unpublished fixture record owned exclusively by this test.
        unsafe {
            zone.record(record_id)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }

        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        core::mem::forget(custody);
        control.bind_zone_record(record);

        let birth = ServiceBirth {
            origin,
            process: TaskKey {
                id: TaskId::from_registry_allocation(NonZeroI32::new(101).unwrap()),
                serial: TaskSerial::from_registry_allocation(generation),
            },
            thread: EntryThreadGeneration::from_raw(generation.get()),
            record,
            // SAFETY: synthetic immutable MM identity for this local fixture.
            mm: unsafe {
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::MIN,
                    carrick_core_abi::ReservationMm::new(1).unwrap(),
                    NonZeroU64::MIN,
                )
            },
        };
        control.service.bind(birth).unwrap();
        let request = control
            .service
            .publish(birth, SnapshotGeneration::INITIAL, operation, None)
            .unwrap();
        task.service_notice
            .publish(request.identity.into())
            .unwrap();
        (region, request, control_ptr)
    }

    #[test]
    fn retained_native_service_accepts_thread_stock_and_rejects_mismatched_reply() {
        let operation = ServiceOperation::CarrierWork {
            entry: OwnerEntry::Syscall,
            demand: CarrierDemand::ThreadStock,
        };

        // Positive path: Stocked reply acknowledges ThreadStock and marks the
        // service cell supplied.
        let (mut region, request, control_ptr) = setup_service_fixture(operation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        // SAFETY: `region` stays live and unmoved across `take` and `acknowledge_work`.
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending ThreadStock notice");
        assert_eq!(service.slot(), SlotId::new(0));
        assert_eq!(service.request().operation, operation);
        service
            .acknowledge_work(CarrierWorkReply::Stocked)
            .expect("Stocked reply must satisfy ThreadStock");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Supplied)
        );

        // Negative path: Delivered reply for ThreadStock demand is refused and
        // leaves the service cell unacknowledged.
        let (mut region, request, control_ptr) = setup_service_fixture(operation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        // SAFETY: `region` stays live across `take` and `acknowledge_work`.
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending ThreadStock notice");
        let err = service
            .acknowledge_work(CarrierWorkReply::Delivered)
            .expect_err("Delivered reply must be refused for ThreadStock demand");
        assert!(
            err.to_string().contains("rejected reply"),
            "unexpected error: {err}"
        );
        let control = unsafe { control_ptr.as_ref() };
        assert!(
            control.service.consume(request.identity).is_err(),
            "refused reply must not mark the service cell supplied"
        );
    }

    #[test]
    fn retained_native_service_fills_entropy_payload() {
        let payload_va = EL1_BOOTSTRAP_METADATA_BASE + 0x2000;
        let payload_offset = (payload_va - EL1_REGION_BASE) as usize;
        let payload_len = 64usize;
        let operation = ServiceOperation::Entropy {
            payload: EntropyPayloadDescriptor::checked(
                GuestVa::new(payload_va),
                GuestLen::new(payload_len as u64),
            )
            .unwrap(),
        };
        let (mut region, request, control_ptr) = setup_service_fixture(operation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        // SAFETY: `region` stays live across `take` and `serve_entropy`.
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap entropy payload must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending Entropy notice");
        service
            .serve_entropy(|bytes| {
                assert_eq!(bytes.len(), payload_len);
                bytes.fill(0xa5);
                true
            })
            .expect("entropy fill succeeds");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Supplied)
        );
        let written = unsafe {
            core::slice::from_raw_parts(region.as_ptr().add(payload_offset), payload_len)
        };
        assert!(written.iter().all(|&b| b == 0xa5));
    }

    #[test]
    fn retained_native_service_refuses_crossing_with_carrier_count_and_declined_fault() {
        use carrick_el1_abi::{Counters, EL1_COUNTERS_OFFSET};
        use carrick_guest_arch::{Access, FaultCause, FaultInfo, NativeOrdinal, SegvCause, UserVa};
        use core::sync::atomic::Ordering;

        // 1. Unserved Crossing: counted in Counters::venue_refused and answered
        //    ServiceResult::Refused (never an unhandled Hypervisor error).
        let ordinal = 451usize;
        let operation = ServiceOperation::Crossing {
            ordinal: NativeOrdinal::new(ordinal as u64),
        };
        let (mut region, request, control_ptr) = setup_service_fixture(operation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        // SAFETY: `region` stays live across `take` and `supply`.
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending Crossing notice");
        service
            .supply(|_, _, owned| {
                let _ = owned.into_parts();
            })
            .expect("Crossing must be refused cleanly with a carrier count");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Refused)
        );
        let counters = unsafe {
            &*region
                .as_ptr()
                .add(EL1_COUNTERS_OFFSET as usize)
                .cast::<Counters>()
        };
        assert_eq!(
            counters.venue_refused[ordinal].load(Ordering::Relaxed),
            1,
            "refused Crossing must increment venue_refused[ordinal]"
        );

        // 2. Unselected declined Fault (policy already declined as SegvCause):
        //    answered ServiceResult::Refused so EL1 delivers SIGSEGV.
        let declined_fault = ServiceOperation::Fault(FaultInfo {
            address: UserVa::new(0xdead_b000),
            access: Access::Write,
            cause: FaultCause::Declined(SegvCause::Unmapped),
        });
        let (mut region, request, control_ptr) = setup_service_fixture(declined_fault);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        // SAFETY: `region` stays live across `take` and `supply`.
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending declined Fault notice");
        service
            .supply(|_, _, owned| {
                let _ = owned.into_parts();
            })
            .expect("declined unselected Fault must complete as Refused");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Refused)
        );
    }

    #[test]
    fn retained_native_service_supplies_selected_fault_and_releases_selection() {
        use carrick_core_abi::service::ServiceFaultSupply;
        use carrick_el1_abi::{
            PortalGrantSlot, PortalGrantWindow, PortalOperation, ReservationIncarnation,
            ReservationMm, ReservationProtection, ReservationRange,
        };
        use carrick_guest_arch::{Access, FaultCause, FaultInfo, KernelVa, UserVa};
        use carrick_sched_core::BoundedSpin;

        let setup_fault = |reply_slot: Option<(u64, PortalGrantWindow)>,
                           cause: FaultCause|
         -> (
            carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
            carrick_core_abi::service::ServiceRequest,
            NonNull<ThreadControlSlot>,
            carrick_sched_core::SpaceIndex,
        ) {
            let mut region = carrick_test_support::TestEl1Region::zeroed();
            let base = region.as_mut_ptr();
            let control_offset = (EL1_BOOTSTRAP_METADATA_BASE - EL1_REGION_BASE) as usize;
            let control_va = EL1_BOOTSTRAP_METADATA_BASE;
            let zone = unsafe { &*(base.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>()) };
            let task = unsafe {
                &*(base
                    .add(EL1_CURRENT_TASKS_OFFSET as usize)
                    .cast::<CurrentTask>())
            };
            let control_ptr =
                NonNull::new(unsafe { base.add(control_offset).cast::<ThreadControlSlot>() })
                    .unwrap();
            let control = unsafe { control_ptr.as_ref() };

            let space_index = zone.spaces.publish_closed(1, 0x8000, 0x8000).unwrap();
            zone.spaces.open(space_index);
            zone.space_entry(NonZeroU64::MIN)
                .unwrap()
                .admit_notifications(NonZeroU64::MIN, &BoundedSpin(0), &|effects| {
                    let _ = effects.defer_handbacks();
                })
                .unwrap();

            let generation = NonZeroU64::new(7).unwrap();
            let identity = ThreadIdentity {
                tid: 101,
                serial: generation.get(),
                mm: 1,
                generation: SnapshotGeneration::INITIAL.raw(),
                control_slot: control_va,
                ..Default::default()
            };
            let record_id = zone.alloc_record(identity).unwrap();
            let record = zone.record_ref(record_id);
            assert!(zone.mark_native_owned(record_id));
            let key = ObjectWaitKey::native_service(record).unwrap();
            zone.bind_object_wait(key, &ShortLockSpin, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            unsafe {
                zone.record(record_id)
                    .publish_owner_continuation(OwnerEntry::Exception);
            }
            control.reset_for_host_birth(BlockedMask(0)).unwrap();
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
            custody.commit_registration();
            custody.commit_native_signal_owner();
            core::mem::forget(custody);
            control.bind_zone_record(record);

            let birth = ServiceBirth {
                origin: ServiceOrigin::Initial,
                process: TaskKey {
                    id: TaskId::from_registry_allocation(NonZeroI32::new(101).unwrap()),
                    serial: TaskSerial::from_registry_allocation(generation),
                },
                thread: EntryThreadGeneration::from_raw(generation.get()),
                record,
                mm: unsafe {
                    El1MmHandle::from_admitted_owner(
                        NonZeroU64::MIN,
                        ReservationMm::new(1).unwrap(),
                        NonZeroU64::MIN,
                    )
                },
            };
            control.service.bind(birth).unwrap();

            let (fault_seq, reply_va) = if let Some((slot_va, window)) = reply_slot {
                let slot_offset = (slot_va - EL1_REGION_BASE) as usize;
                let grant_slot = unsafe { &*(base.add(slot_offset).cast::<PortalGrantSlot>()) };
                assert!(
                    grant_slot.publish_fault_selection(window.operation.sequence.get(), window)
                );
                assert!(zone.spaces.bind_selection(1));
                (
                    Some(window.operation.sequence),
                    Some(KernelVa::new(slot_va)),
                )
            } else {
                (None, None)
            };
            let operation = ServiceOperation::Fault(FaultInfo {
                address: UserVa::new(0x0062_cf00_0040),
                access: Access::Write,
                cause,
            });
            let request = control
                .service
                .publish_with_reply(
                    birth,
                    SnapshotGeneration::INITIAL,
                    operation,
                    fault_seq,
                    reply_va,
                )
                .unwrap();
            task.service_notice
                .publish(request.identity.into())
                .unwrap();
            (region, request, control_ptr, space_index)
        };

        let window = PortalGrantWindow {
            operation: PortalOperation {
                carrier: NonZeroU64::MIN,
                mm: ReservationMm::new(1).unwrap(),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(9).unwrap(),
            },
            mapping_incarnation: ReservationIncarnation::new(3).unwrap(),
            range: ReservationRange::new(0x0062_cf00_0000, 0x0062_cf00_1000).unwrap(),
            fault_page: 0x0062_cf00_0000,
            protection: ReservationProtection::READ_WRITE,
            host_backing: None,
            fork_sequence: None,
        };
        let reply_slot_va = EL1_BOOTSTRAP_METADATA_BASE + 0x4000;

        // 1. Selected Backing fault: `take` extracts selection and decrements
        //    MM bound_selections (1 -> 0); `supply_fault` returning Ok(true)
        //    marks ServiceResult::Supplied.
        let (mut region, request, control_ptr, space_index) =
            setup_fault(Some((reply_slot_va, window)), FaultCause::Translation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let zone = unsafe {
            &*(region
                .as_ptr()
                .add(EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables>())
        };
        assert_eq!(zone.spaces.bound_selections(space_index), 1);
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap reply slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending Fault notice");
        assert_eq!(
            zone.spaces.bound_selections(space_index),
            0,
            "taking a bound fault selection must release the MM's selection count"
        );
        assert_eq!(
            service.fault_selection(),
            Some(ServiceFaultSupply::Backing(window))
        );
        service
            .supply_fault(|fault, selection| {
                assert_eq!(fault.address.raw(), 0x0062_cf00_0040);
                assert_eq!(selection, ServiceFaultSupply::Backing(window));
                Ok(true)
            })
            .expect("selected fault supply must succeed");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Supplied)
        );

        // 2. Selected Backing fault where resolver declines (Ok(false)):
        //    completes as ServiceResult::Refused.
        let (mut region, request, control_ptr, _) =
            setup_fault(Some((reply_slot_va, window)), FaultCause::Translation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap reply slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending Fault notice");
        service
            .supply_fault(|_, _| Ok(false))
            .expect("declined fault supply must complete cleanly");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Refused)
        );

        // 3. Negative path: unselected Translation fault (still awaits supply)
        //    must fail closed as a broken ring invariant, never SIGSEGV.
        let (mut region, request, control_ptr, _) = setup_fault(None, FaultCause::Translation);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending unselected Translation Fault notice");
        let err = service
            .supply_fault(|_, _| panic!("unselected fault must not invoke resolver"))
            .expect_err("unselected Translation fault must fail closed");
        assert!(
            err.to_string().contains("native fault supply unselected"),
            "unexpected error: {err}"
        );
        let control = unsafe { control_ptr.as_ref() };
        assert!(
            control.service.consume(request.identity).is_err(),
            "broken unselected fault must not be marked Refused"
        );
    }

    #[test]
    fn retained_native_service_supplies_host_file_and_counts_refusal() {
        use carrick_core_abi::service::{ExecCapabilityId, HostFilePayloadDescriptor};
        use carrick_el1_abi::{Counters, EL1_COUNTERS_OFFSET};
        use carrick_guest_arch::NativeOrdinal;
        use carrick_hal::fork_stock::{NativeHostFileRefused, NativeHostFileReply};

        let payload_va = EL1_BOOTSTRAP_METADATA_BASE + 0x4000;
        let payload_offset = (payload_va - EL1_REGION_BASE) as usize;
        let payload_len = carrick_core_abi::host_file::HOST_FILE_HEADER_BYTES;
        let make_op = |ordinal: u64| ServiceOperation::HostFile {
            capability: ExecCapabilityId::new(NonZeroU64::MIN),
            payload: HostFilePayloadDescriptor::checked(
                GuestVa::new(payload_va),
                GuestLen::new(payload_len as u64),
                NativeOrdinal::new(ordinal),
            )
            .unwrap(),
        };

        let expected_cap = ExecCapabilityId::new(NonZeroU64::MIN);
        let encode_record =
            |region: &mut carrick_test_support::TestEl1Region,
             op: carrick_core_abi::host_file::HostFileOp| {
                // SAFETY: payload sits inside the exclusively owned bootstrap region.
                let slice = unsafe {
                    core::slice::from_raw_parts_mut(
                        region.as_mut_ptr().add(payload_offset),
                        payload_len,
                    )
                };
                carrick_core_abi::host_file::encode(
                    slice,
                    carrick_core_abi::host_file::HostFileHeader {
                        op,
                        table: [0; 3],
                        fd: 1,
                        flags: 0,
                        args: [0; 4],
                    },
                    &[],
                    0,
                )
                .unwrap();
            };

        // 1. Replied(None): edits pinned payload in place and completes Supplied.
        let (mut region, request, control_ptr) = setup_service_fixture(make_op(64));
        encode_record(&mut region, carrick_core_abi::host_file::HostFileOp::Read);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap host-file payload must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending HostFile notice");
        service
            .supply_host_file(
                |cap| (cap == expected_cap).then_some(()),
                |(), req, bytes| {
                    assert_eq!(req.identity, request.identity);
                    let view =
                        carrick_core_abi::host_file::HostFileRequestView::parse(bytes).unwrap();
                    assert_eq!(
                        view.header().op,
                        carrick_core_abi::host_file::HostFileOp::Read
                    );
                    view.reply(0, &[]).unwrap();
                    Ok(NativeHostFileReply::Replied(None))
                },
            )
            .expect("host-file supply must succeed");
        let reply = unsafe {
            carrick_core_abi::host_file::reply(core::slice::from_raw_parts(
                region.as_ptr().add(payload_offset),
                payload_len,
            ))
        };
        assert_eq!(reply.map(|r| r.result), Some(0));
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Supplied)
        );

        // 2. HostReadyWait: completes as ServiceResult::Wait on the requester's MM.
        let (mut region, request, control_ptr) = setup_service_fixture(make_op(63));
        encode_record(&mut region, carrick_core_abi::host_file::HostFileOp::Read);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap host-file payload must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending waiting HostFile notice");
        let expected_wait =
            carrick_core_abi::PortalOwnerWait::host_readiness(request.identity.birth.mm, 7);
        service
            .supply_host_file(
                |cap| (cap == expected_cap).then_some(()),
                |(), _, _| Ok(NativeHostFileReply::HostReadyWait { revision: 7 }),
            )
            .expect("host-file wait must complete cleanly");
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Wait(expected_wait))
        );

        // 3. NativeHostFileRefused: records RefusalVenue::Carrier on ordinal 64
        //    and completes as ServiceResult::Refused.
        let (mut region, request, control_ptr) = setup_service_fixture(make_op(64));
        encode_record(&mut region, carrick_core_abi::host_file::HostFileOp::Read);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap host-file payload must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending refused HostFile notice");
        service
            .supply_host_file(
                |cap| (cap == expected_cap).then_some(()),
                |(), _, _| Err(NativeHostFileRefused),
            )
            .expect("refused host-file must complete cleanly");
        let counters = unsafe {
            &*(region
                .as_ptr()
                .add(EL1_COUNTERS_OFFSET as usize)
                .cast::<Counters>())
        };
        assert_eq!(
            counters.venue_refused[64].load(core::sync::atomic::Ordering::Relaxed),
            1,
            "refused HostFile must record a carrier refusal count for ordinal 64"
        );
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Refused)
        );

        // 4. Negative path: non-HostFile ticket passed to supply_host_file is rejected.
        let (mut region, _request, _control_ptr) =
            setup_service_fixture(ServiceOperation::Crossing {
                ordinal: NativeOrdinal::new(64),
            });
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap control slot must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending Crossing notice");
        let err = service
            .supply_host_file(
                |_| Some(()),
                |(), _, _| panic!("non-HostFile must not invoke host-file server"),
            )
            .expect_err("supply_host_file must reject non-HostFile ticket");
        assert!(
            err.to_string().contains("non-HostFile"),
            "unexpected error: {err}"
        );

        // 5. P0-7 negative witness: foreign ExecCapabilityId refuses without
        //    invoking the file service or touching child source custody.
        let foreign_cap = ExecCapabilityId::new(NonZeroU64::new(0xdead_beef).unwrap());
        let (mut region, request, control_ptr) =
            setup_service_fixture(ServiceOperation::HostFile {
                capability: foreign_cap,
                payload: HostFilePayloadDescriptor::checked(
                    GuestVa::new(payload_va),
                    GuestLen::new(payload_len as u64),
                    NativeOrdinal::new(64),
                )
                .unwrap(),
            });
        encode_record(
            &mut region,
            carrick_core_abi::host_file::HostFileOp::MapPrivate,
        );
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<(), ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |_, _, _| panic!("bootstrap host-file payload must not invoke dynamic pin_range"),
            )
        }
        .unwrap()
        .expect("pending foreign-cap HostFile notice");
        let mut source_calls = 0usize;
        let mut serve_calls = 0usize;
        service
            .supply_host_file_with_sources(
                |cap| (cap == expected_cap).then_some(()),
                |_| {
                    source_calls += 1;
                    Some(())
                },
                || None,
                |(), _, _, _| {
                    serve_calls += 1;
                    Ok(NativeHostFileReply::Replied(None))
                },
            )
            .expect("foreign capability must complete Refused");
        assert_eq!(source_calls, 0, "foreign capability must not touch sources");
        assert_eq!(
            serve_calls, 0,
            "foreign capability must not invoke file service"
        );
        let control = unsafe { control_ptr.as_ref() };
        assert_eq!(
            control.service.consume(request.identity),
            Ok(ServiceResult::Refused)
        );

        // 6. P0-7 negative witness: descendant MapPrivate / Readlinkat / Read
        //    with stale/absent child source custody (`with_sources` -> None)
        //    refuses BEFORE invoking the file service (never skips
        //    `prepare_private_mapping`).
        for op in [
            carrick_core_abi::host_file::HostFileOp::MapPrivate,
            carrick_core_abi::host_file::HostFileOp::Readlinkat,
            carrick_core_abi::host_file::HostFileOp::Read,
        ] {
            let (mut region, request, control_ptr) = setup_service_fixture_with_origin(
                make_op(64),
                carrick_core_abi::service::ServiceOrigin::Descendant,
            );
            encode_record(&mut region, op);
            let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
            let service = unsafe {
                RetainedNativeService::<(), ()>::take(
                    region_ptr,
                    (),
                    NonZeroU64::MIN,
                    SlotId::new(0),
                    noop_deliver,
                    |_, _, _| panic!("bootstrap payload must not pin dynamic"),
                )
            }
            .unwrap()
            .expect("pending descendant HostFile notice");
            let mut serve_calls = 0usize;
            service
                .supply_host_file_with_sources(
                    |cap| (cap == expected_cap).then_some(()),
                    |_| None,
                    || None,
                    |(), _, _, _| {
                        serve_calls += 1;
                        Ok(NativeHostFileReply::Replied(None))
                    },
                )
                .expect("stale descendant must complete Refused");
            assert_eq!(
                serve_calls, 0,
                "stale descendant {op:?} must never invoke file service"
            );
            let control = unsafe { control_ptr.as_ref() };
            assert_eq!(
                control.service.consume(request.identity),
                Ok(ServiceResult::Refused)
            );
        }

        // 7. Root vfork borrower admission witness: a live `LiveVforkRootBorrower`
        //    proof matching `(birth.mm, birth.process)` admits non-`MapPrivate`
        //    descendant ops (`Read`, `Readlinkat`) when child sources are absent,
        //    still refuses `MapPrivate` without child sources, and refuses a
        //    proof minted for a different borrower serial or lender incarnation.
        {
            use carrick_el1_abi::{
                EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
                ForkLifecycleLoan, VforkBorrower,
            };
            use carrick_guest_arch::{
                AddressContext, ContextGeneration, CpuId, FrameGpa, MmGeneration, RootGpa,
            };
            use carrick_hal::asid::AsidAllocator;
            use carrick_hal::fork_stock::{ForkStock, GrantExecution, TableReserve};

            let mint_vfork_proof = |owner: carrick_el1_abi::El1MmHandle,
                                    borrower: VforkBorrower| {
                let mut stock = ForkStock::<AsidAllocator, ()>::new(
                    owner.carrier(),
                    None,
                    AsidAllocator::new(),
                );
                let root_gpa = RootGpa::page_aligned(FrameGpa::new(0x10_0000)).unwrap();
                stock.register_root(owner, root_gpa).unwrap();
                stock.provide_arm_control_capacity(0x1_0000_0000).unwrap();
                stock
                    .install(
                        Vec::new(),
                        TableReserve::default(),
                        vec![ForkLifecycleLoan::ARM_DEFAULT],
                    )
                    .unwrap();
                let binding = ExecutionBinding {
                    task: EntryTaskKey::from_raw(1),
                    generation: SnapshotGeneration::from_raw(11),
                    mm: EntryMmKey::from_raw(owner.mm().raw()),
                    thread_generation: EntryThreadGeneration::from_raw(101),
                };
                let ctx = AddressContext {
                    mm: MmGeneration::new(NonZeroU64::new(owner.mm().raw()).unwrap()),
                    root: root_gpa,
                    generation: ContextGeneration::new(owner.incarnation()),
                };
                let exec = GrantExecution::new(CpuId::new(0), binding, ctx);
                stock.lend_lifecycle(exec, borrower, |_| true).unwrap();
                stock
                    .authenticate_vfork_root_borrower(owner, borrower)
                    .expect("registered root with live loan must mint proof")
            };

            // Positive: matching live root vfork borrower admits Read & Readlinkat.
            for op in [
                carrick_core_abi::host_file::HostFileOp::Read,
                carrick_core_abi::host_file::HostFileOp::Readlinkat,
            ] {
                let (mut region, request, control_ptr) = setup_service_fixture_with_origin(
                    make_op(64),
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                );
                encode_record(&mut region, op);
                let borrower = VforkBorrower::of(request.identity.birth.process)
                    .expect("fixture process must fit VforkBorrower");
                let proof = mint_vfork_proof(request.identity.birth.mm, borrower);
                let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
                let service = unsafe {
                    RetainedNativeService::<(), ()>::take(
                        region_ptr,
                        (),
                        NonZeroU64::MIN,
                        SlotId::new(0),
                        noop_deliver,
                        |_, _, _| panic!("bootstrap payload must not pin dynamic"),
                    )
                }
                .unwrap()
                .expect("pending vfork-borrower HostFile notice");
                let mut serve_calls = 0usize;
                service
                    .supply_host_file_with_sources(
                        |cap| (cap == expected_cap).then_some(()),
                        |_| None,
                        || Some(proof),
                        |(), _, _, exe| {
                            assert!(exe.is_none());
                            serve_calls += 1;
                            Ok(NativeHostFileReply::Replied(None))
                        },
                    )
                    .expect("live vfork borrower must complete Supplied");
                assert_eq!(
                    serve_calls, 1,
                    "live root vfork borrower {op:?} must invoke file service"
                );
                let control = unsafe { control_ptr.as_ref() };
                assert_eq!(
                    control.service.consume(request.identity),
                    Ok(ServiceResult::Supplied)
                );
            }

            // Negative A: MapPrivate STILL refuses even with a matching live vfork proof!
            {
                let (mut region, request, control_ptr) = setup_service_fixture_with_origin(
                    make_op(64),
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                );
                encode_record(
                    &mut region,
                    carrick_core_abi::host_file::HostFileOp::MapPrivate,
                );
                let borrower = VforkBorrower::of(request.identity.birth.process).unwrap();
                let proof = mint_vfork_proof(request.identity.birth.mm, borrower);
                let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
                let service = unsafe {
                    RetainedNativeService::<(), ()>::take(
                        region_ptr,
                        (),
                        NonZeroU64::MIN,
                        SlotId::new(0),
                        noop_deliver,
                        |_, _, _| panic!("bootstrap payload must not pin dynamic"),
                    )
                }
                .unwrap()
                .expect("pending vfork-borrower MapPrivate notice");
                let mut serve_calls = 0usize;
                service
                    .supply_host_file_with_sources(
                        |cap| (cap == expected_cap).then_some(()),
                        |_| None,
                        || Some(proof),
                        |(), _, _, _| {
                            serve_calls += 1;
                            Ok(NativeHostFileReply::Replied(None))
                        },
                    )
                    .expect("vfork MapPrivate without child sources must complete Refused");
                assert_eq!(
                    serve_calls, 0,
                    "MapPrivate must never bypass child ForkHostBackingCustody"
                );
                let control = unsafe { control_ptr.as_ref() };
                assert_eq!(
                    control.service.consume(request.identity),
                    Ok(ServiceResult::Refused)
                );
            }

            // Negative B: Proof minted for a DIFFERENT borrower or DIFFERENT root incarnation refuses!
            for (why, wrong_incarnation, wrong_borrower) in [
                ("mismatched root incarnation", true, false),
                ("mismatched borrower serial", false, true),
            ] {
                let (mut region, request, control_ptr) = setup_service_fixture_with_origin(
                    make_op(64),
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                );
                encode_record(&mut region, carrick_core_abi::host_file::HostFileOp::Read);
                let owner = if wrong_incarnation {
                    // SAFETY: test constructs a distinct-incarnation handle for negative proof check.
                    unsafe {
                        carrick_el1_abi::El1MmHandle::from_admitted_owner(
                            request.identity.birth.mm.carrier(),
                            request.identity.birth.mm.mm(),
                            NonZeroU64::new(request.identity.birth.mm.incarnation().get() + 1)
                                .unwrap(),
                        )
                    }
                } else {
                    request.identity.birth.mm
                };
                let real_borrower = VforkBorrower::of(request.identity.birth.process).unwrap();
                let borrower = if wrong_borrower {
                    VforkBorrower::from_wire(real_borrower.wire() ^ (1u64 << 32)).unwrap()
                } else {
                    real_borrower
                };
                let proof = mint_vfork_proof(owner, borrower);
                let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
                let service = unsafe {
                    RetainedNativeService::<(), ()>::take(
                        region_ptr,
                        (),
                        NonZeroU64::MIN,
                        SlotId::new(0),
                        noop_deliver,
                        |_, _, _| panic!("bootstrap payload must not pin dynamic"),
                    )
                }
                .unwrap()
                .expect("pending mismatched-vfork HostFile notice");
                let mut serve_calls = 0usize;
                service
                    .supply_host_file_with_sources(
                        |cap| (cap == expected_cap).then_some(()),
                        |_| None,
                        || Some(proof),
                        |(), _, _, _| {
                            serve_calls += 1;
                            Ok(NativeHostFileReply::Replied(None))
                        },
                    )
                    .expect("mismatched vfork proof must complete Refused");
                assert_eq!(serve_calls, 0, "{why} must NEVER invoke file service");
                let control = unsafe { control_ptr.as_ref() };
                assert_eq!(
                    control.service.consume(request.identity),
                    Ok(ServiceResult::Refused)
                );
            }
        }
    }

    #[test]
    fn publish_exec_prepared_retains_dynamic_manifest_pin_through_sealed_write() {
        use carrick_core_abi::service::{
            ExecAdoptionReceipt, ExecCapabilityId, ExecPayloadDescriptor, ExecSuccessorBacking,
            ExecSuccessorEntry, ExecSuccessorManifest,
        };
        use carrick_el1_abi::{EL1_DYNAMIC_METADATA_BASE, ReservationMm};
        use carrick_guest_arch::{
            Asid, FrameGpa, GuestLen, GuestVa, KernelVa, NativeOrdinal, RootGpa, UserVa,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TrackedPin(Arc<AtomicBool>);
        impl Drop for TrackedPin {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dynamic_manifest_va = EL1_DYNAMIC_METADATA_BASE + 0x2000;
        let payload_offset = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize + 0x2000;
        let payload_va = carrick_el1_abi::EL1_REGION_BASE + payload_offset as u64;
        let operation = ServiceOperation::Exec {
            capability: ExecCapabilityId::new(NonZeroU64::MIN),
            payload: ExecPayloadDescriptor::checked(
                GuestVa::new(payload_va),
                GuestLen::new(64),
                NativeOrdinal::new(221),
            )
            .unwrap(),
        };

        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let base = region.as_mut_ptr();
        // SAFETY: zeroed aligned region owned by this test.
        let zone = unsafe { &*(base.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>()) };
        let task = unsafe {
            &*(base
                .add(EL1_CURRENT_TASKS_OFFSET as usize)
                .cast::<CurrentTask>())
        };
        let control_offset = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize + 0x1000;
        let control_va = carrick_el1_abi::EL1_REGION_BASE + control_offset as u64;
        let control_ptr = NonNull::new(unsafe { base.add(control_offset) })
            .unwrap()
            .cast::<ThreadControlSlot>();
        let control = unsafe { control_ptr.as_ref() };
        let generation = NonZeroU64::new(1).unwrap();
        let identity = ThreadIdentity {
            tid: 101,
            serial: generation.get(),
            mm: 1,
            generation: SnapshotGeneration::INITIAL.raw(),
            control_slot: control_va,
            ..Default::default()
        };
        let record_id = zone.alloc_record(identity).unwrap();
        let record = zone.record_ref(record_id);
        assert!(zone.mark_native_owned(record_id));
        let key = ObjectWaitKey::native_service(record).unwrap();
        zone.bind_object_wait(key, &ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        unsafe {
            zone.record(record_id)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        control.reset_for_host_birth(BlockedMask(0)).unwrap();
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        core::mem::forget(custody);
        control.bind_zone_record(record);
        let birth = ServiceBirth {
            origin: ServiceOrigin::Descendant,
            process: TaskKey {
                id: TaskId::from_registry_allocation(NonZeroI32::new(101).unwrap()),
                serial: TaskSerial::from_registry_allocation(generation),
            },
            thread: EntryThreadGeneration::from_raw(generation.get()),
            record,
            mm: unsafe {
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::MIN,
                    ReservationMm::new(1).unwrap(),
                    NonZeroU64::MIN,
                )
            },
        };
        control.service.bind(birth).unwrap();
        let request = control
            .service
            .publish_with_reply(
                birth,
                SnapshotGeneration::INITIAL,
                operation,
                None,
                Some(KernelVa::new(dynamic_manifest_va)),
            )
            .unwrap();
        task.service_notice
            .publish(request.identity.into())
            .unwrap();

        let successor_mm = ReservationMm::new(9).unwrap();
        let root_generation = NonZeroU64::new(42).unwrap();
        let mut manifest_box = Box::new(ExecSuccessorManifest::propose(
            request.identity,
            successor_mm,
            root_generation,
        ));
        let manifest_ptr = NonNull::from(&mut *manifest_box).cast::<u8>();
        let pin_dropped = Arc::new(AtomicBool::new(false));
        let pin_flag = Arc::clone(&pin_dropped);
        let region_ptr = NonNull::new(region.as_mut_ptr()).unwrap();
        let service = unsafe {
            RetainedNativeService::<TrackedPin, ()>::take(
                region_ptr,
                (),
                NonZeroU64::MIN,
                SlotId::new(0),
                noop_deliver,
                |addr, _len, _align| {
                    assert_eq!(addr, dynamic_manifest_va);
                    Ok((manifest_ptr, TrackedPin(Arc::clone(&pin_flag))))
                },
            )
        }
        .unwrap()
        .expect("pending Exec notice");

        let receipt = ExecAdoptionReceipt::checked(NonZeroU64::new(77).unwrap()).unwrap();
        let backing = ExecSuccessorBacking {
            root: RootGpa::page_aligned(FrameGpa::new(0x40_0000)).unwrap(),
            asid: Asid::from_registry_allocation(core::num::NonZeroU16::new(5).unwrap()),
            asid_generation: NonZeroU64::new(3).unwrap(),
        };
        let entry = ExecSuccessorEntry {
            entry: UserVa::new(0x40_1000),
            stack_pointer: UserVa::new(0x7fff_0000),
        };
        let mut pin_live_at_seal = false;
        service
            .publish_exec_prepared(
                receipt,
                successor_mm,
                root_generation,
                backing,
                entry,
                || {
                    pin_live_at_seal = !pin_dropped.load(Ordering::Acquire);
                    Ok(())
                },
                || panic!("uncontested exec publish must not cancel"),
            )
            .expect("publish_exec_prepared must succeed");
        assert!(
            pin_live_at_seal,
            "dynamic ExecSuccessorManifest pin must stay live through on_seal and sealed write"
        );
        assert!(
            pin_dropped.load(Ordering::Acquire),
            "dynamic ExecSuccessorManifest pin must drop once publish_exec_prepared finishes"
        );
        let view = manifest_box
            .open(request.identity, receipt)
            .expect("sealed manifest written while pinned");
        assert_eq!(view.successor_mm, successor_mm);
        assert_eq!(view.root_generation, root_generation);
    }
}
