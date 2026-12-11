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

struct RetainedEntropyPayload<P> {
    pointer: core::ptr::NonNull<u8>,
    len: usize,
    _pin: Option<P>,
}

// SAFETY: `_pin` (or the parent `RetainedNativeService`'s retained EL1 region
// for bootstrap metadata) keeps the slice valid until this value drops.
unsafe impl<P: Send> Send for RetainedEntropyPayload<P> {}

impl<P> RetainedEntropyPayload<P> {
    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the ring staged this exact owned payload window and parked
        // waiting for the service reply before reading it.
        unsafe { core::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
    }
}

/// A native-service ticket taken from a stopped ARM slot over a retained EL1
/// region and a carrier metadata-range pinner (`SoftRetainedMetadata` today).
///
/// Implements [`Aarch64NativeService`], so the runtime's shared
/// `finish_native_service` serves `CarrierWork` (including on-demand
/// thread-pool stocking) and `Entropy` through one path.
pub struct RetainedNativeService<P: Send + 'static, R: Send + 'static> {
    region: core::ptr::NonNull<u8>,
    slot: carrick_sched_core::SlotId,
    ticket: carrick_core_abi::service::ServiceTicket<RetainedServicePin<P, R>>,
    entropy_payload: Option<RetainedEntropyPayload<P>>,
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
        let ticket = match ticket {
            Ok(ticket) => ticket,
            Err(ServiceError::Stale) => return Err(miss("native-service cell rejected selector")),
            Err(_) => return Err(miss("native-service cell claim refused")),
        };
        let entropy_payload = match ticket.request().operation {
            ServiceOperation::Entropy { payload } => {
                let len = usize::try_from(payload.length().raw())
                    .map_err(|_| miss("entropy payload length overflow"))?;
                let (pointer, pin) = resolve_range(payload.address().raw(), len, 1)?;
                Some(RetainedEntropyPayload {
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
            entropy_payload,
            deliver,
        }))
    }

    fn finish(self, supplied: bool) -> Result<carrick_sched_core::WakeEffects, TrapError> {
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
        self.ticket
            .complete(supplied)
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
        let payload = self.entropy_payload.as_mut().ok_or_else(|| {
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
        Err(TrapError::Hypervisor(format!(
            "retained native service does not serve {:?}",
            self.request().operation
        )))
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
            origin: ServiceOrigin::Initial,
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
}
