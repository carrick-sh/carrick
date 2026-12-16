//! Host readers of a stopped AArch64 CPU's EL1 ABI records: its current
//! task, the zone tables and the wire records on its EL1 stack. Every
//! AArch64 carrier (HVF, soft) authenticates a stopped lane's crossing
//! through these, never through a carrier-private copy.

/// Raw view of the retained kernel ABI mapping. It carries no shared byte
/// slice: a wire reply mutates its stopped CPU's stack while other CPUs may
/// use disjoint atomic ABI records in the same mapping.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct RetainedAbiRegion<'a> {
    base: core::ptr::NonNull<u8>,
    _retained: core::marker::PhantomData<&'a core::cell::UnsafeCell<u8>>,
}
impl<'a> RetainedAbiRegion<'a> {
    /// # Safety
    /// The caller retains an initialized EL1 mapping of `len` bytes through
    /// `'a`. Only the synchronously stopped CPU may access its wire stack;
    /// shared fixed records use their ABI atomics and ownership protocol.
    pub unsafe fn new(base: *mut u8, len: usize) -> Option<Self> {
        let base = core::ptr::NonNull::new(base)?;
        if len != carrick_el1_abi::EL1_REGION_SIZE as usize {
            return None;
        }
        Some(Self {
            base,
            _retained: core::marker::PhantomData,
        })
    }
    pub fn record_ptr<T>(self, offset: usize) -> Option<*mut T> {
        if offset.checked_add(core::mem::size_of::<T>())?
            > carrick_el1_abi::EL1_REGION_SIZE as usize
        {
            return None;
        }
        // SAFETY: checked offset remains inside the retained mapping.
        let pointer = unsafe { self.base.as_ptr().add(offset) };
        pointer
            .addr()
            .is_multiple_of(core::mem::align_of::<T>())
            .then_some(pointer.cast())
    }

    /// The guest's shared reservation table in the retained carrier region,
    /// where a retired MM's root leaves its owed returns for the MM's release
    /// receipt ([`carrick_hal::fork_stock::release_unpublished_child_mm`]).
    ///
    /// Returns the policy- and geometry-neutral
    /// [`carrick_core::mm::reservation::RetiredReservationTable`] view, whose
    /// layout and `LAYOUT_HASH` are identical to the EL1 reservation table and
    /// which exposes only whole-MM retired-return settlement and lock-free
    /// inspection.
    pub fn retired_reservations(
        self,
    ) -> Option<&'a carrick_core::mm::reservation::RetiredReservationTable> {
        let pointer = self.record_ptr::<carrick_core::mm::reservation::RetiredReservationTable>(
            carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize,
        )?;
        // SAFETY: the zero-valid reservation table in the retained EL1 region;
        // every field is atomic or guarded by its owner's root lock, and
        // whole-MM settlement touches only retired MMs' deferred-return slots.
        Some(unsafe { &*pointer })
    }

    /// The guest's shared COW grant pool in the retained carrier region.
    pub fn cow_grant_pool(self) -> Option<&'a carrick_el1_abi::CowGrantPool> {
        let pointer = self.record_ptr::<carrick_el1_abi::CowGrantPool>(
            carrick_el1_abi::EL1_COW_GRANT_POOL_OFFSET as usize,
        )?;
        // SAFETY: zero-valid atomic `CowGrantPool` at its fixed ABI offset in
        // the retained EL1 region for `'a`.
        Some(unsafe { &*pointer })
    }
}

/// Exclusive host authority over one stopped AArch64 CPU's ABI stack for a
/// single synchronous crossing (ops 5, 11, 13).
///
/// Non-`Copy` and non-`Clone`: readers tie their lifetime to `&self`
/// ([`Self::stack_record`]) and mutable crossing handlers take `&mut self`,
/// making overlapping shared/mutable stack-record views and re-entrant handler
/// calls from inside callbacks unrepresentable in safe Rust (#4145 P0-1).
///
/// Safe code cannot construct a crossing directly:
/// ```compile_fail,E0133
/// use carrick_aarch64::stopped_abi::{RetainedAbiRegion, StoppedAbiCrossing};
/// use carrick_guest_arch::CpuId;
/// fn forge(region: RetainedAbiRegion<'_>, cpu: CpuId) -> StoppedAbiCrossing<'_> {
///     StoppedAbiCrossing::new(region, cpu)
/// }
/// ```
///
/// Safe code cannot keep a stack-record reader alive across a mutable crossing:
/// ```compile_fail,E0502
/// use carrick_aarch64::fork_crossing::serve_exec_cancel;
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_el1_abi::NativeExecCancellation;
/// use carrick_guest_arch::KernelVa;
/// fn overlap(mut crossing: StoppedAbiCrossing<'_>, addr: KernelVa) {
///     let reader = crossing.stack_record::<NativeExecCancellation>(addr);
///     let _ = serve_exec_cancel(&mut crossing, addr, 0, 0, |_, _| None::<()>, |_| {});
///     let _ = reader;
/// }
/// ```
///
/// A callback cannot re-enter a mutable crossing while the outer handler holds
/// `&mut StoppedAbiCrossing`:
/// ```compile_fail,E0499
/// use carrick_aarch64::fork_crossing::serve_exec_cancel;
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_guest_arch::KernelVa;
/// fn reenter(mut crossing: StoppedAbiCrossing<'_>, addr: KernelVa) {
///     let _ = serve_exec_cancel(
///         &mut crossing,
///         addr,
///         0,
///         0,
///         |_, _| {
///             let _ = serve_exec_cancel(&mut crossing, addr, 0, 0, |_, _| None::<()>, |_| {});
///             None::<()>
///         },
///         |_| {},
///     );
/// }
/// ```
#[derive(Debug)]
pub struct StoppedAbiCrossing<'a> {
    region: RetainedAbiRegion<'a>,
    cpu: carrick_guest_arch::CpuId,
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed marker for AArch64 EL1 stack ABI wire records whose in-place
/// representation consists solely of plain integer/byte words (so every bit
/// pattern is a valid Rust value) and whose accessors validate magic/state
/// before producing Rust domain types (#4170 P0-4).
///
/// Safe external code cannot pass arbitrary types such as `bool` or
/// `NonZeroU64` to [`StoppedAbiCrossing::stack_record`]:
/// ```compile_fail,E0277
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_guest_arch::KernelVa;
/// fn invalid_bool(crossing: &StoppedAbiCrossing<'_>, address: KernelVa) {
///     let _: Option<&bool> = crossing.stack_record::<bool>(address);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use core::num::NonZeroU64;
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_guest_arch::KernelVa;
/// fn invalid_nonzero(crossing: &StoppedAbiCrossing<'_>, address: KernelVa) {
///     let _: Option<&NonZeroU64> = crossing.stack_record::<NonZeroU64>(address);
/// }
/// ```
///
/// External crates cannot implement `StoppedStackRecord`:
/// ```compile_fail,E0277
/// use carrick_aarch64::stopped_abi::StoppedStackRecord;
/// struct Foreign(u64);
/// unsafe impl StoppedStackRecord for Foreign {}
/// ```
///
/// # Safety
/// Every bit pattern of `Self` must be a valid Rust value (no niches, `bool`,
/// references, or padding invariants relied upon by `&Self` / `&mut Self`).
pub unsafe trait StoppedStackRecord: sealed::Sealed {}

macro_rules! impl_stopped_stack_record {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl sealed::Sealed for $ty {}
            // SAFETY: `$ty` is an ABI wire record composed purely of plain
            // integer/byte arrays (`[u64; N]` or `{ bytes: [u8; 256], len: u32 }`),
            // so every bit pattern is a valid Rust value.
            unsafe impl StoppedStackRecord for $ty {}
        )+
    };
}

impl_stopped_stack_record!(
    carrick_core_abi::NativeRootExit,
    carrick_core_abi::NativeRunFailure,
    carrick_el1_abi::NativeDiagnostic,
    carrick_el1_abi::NativeChildRetire,
    carrick_el1_abi::NativeExecAdoption,
    carrick_el1_abi::NativeExecCancellation,
    carrick_el1_abi::ForkStockExchange,
    carrick_el1_abi::ForkStockSettlement,
    carrick_el1_abi::NativeDescriptorSettlement,
    carrick_el1_abi::VforkLifecycleExchange,
);

impl<'a> StoppedAbiCrossing<'a> {
    /// Claim exclusive access to `cpu`'s stopped EL1 ABI stack inside `region`
    /// for one synchronous host crossing.
    ///
    /// # Safety
    /// `cpu` must be synchronously stopped on the host for this crossing, and
    /// no other [`StoppedAbiCrossing`] or raw reference to `cpu`'s EL1 stack
    /// may coexist for `'a`.
    pub unsafe fn new(region: RetainedAbiRegion<'a>, cpu: carrick_guest_arch::CpuId) -> Self {
        Self { region, cpu }
    }

    pub const fn region(&self) -> RetainedAbiRegion<'a> {
        self.region
    }

    pub const fn cpu(&self) -> carrick_guest_arch::CpuId {
        self.cpu
    }

    /// Borrow a complete aligned wire record immutably for the lifetime of
    /// `&self`, preventing any overlapping `&mut self` crossing handler.
    pub fn stack_record<T: StoppedStackRecord>(
        &self,
        address: carrick_guest_arch::KernelVa,
    ) -> Option<&T> {
        let pointer = abi_stack_ptr::<T>(self.region, self.cpu, address)?;
        // SAFETY: `self` exclusively holds `cpu`'s stopped stack for `&self`,
        // and `T: StoppedStackRecord` admits every bit pattern.
        Some(unsafe { &*pointer })
    }

    /// Borrow a complete aligned wire record mutably for the lifetime of
    /// `&mut self`, preventing overlapping readers and callback re-entry.
    pub(crate) fn stack_record_mut<T: StoppedStackRecord>(
        &mut self,
        address: carrick_guest_arch::KernelVa,
    ) -> Option<&mut T> {
        let pointer = abi_stack_ptr::<T>(self.region, self.cpu, address)?;
        // SAFETY: `&mut self` exclusively holds `cpu`'s stopped stack, and
        // `T: StoppedStackRecord` admits every bit pattern.
        Some(unsafe { &mut *pointer })
    }
}

/// Read only a complete aligned terminal record on the stopped CPU's ABI stack
/// through its exclusive [`StoppedAbiCrossing`] borrow.
pub fn root_stack_record<'c>(
    crossing: &'c StoppedAbiCrossing<'_>,
    address: carrick_guest_arch::KernelVa,
) -> Option<&'c carrick_core_abi::NativeRootExit> {
    crossing.stack_record::<carrick_core_abi::NativeRootExit>(address)
}

/// Read only a complete aligned diagnostic record on the stopped CPU's ABI stack
/// through its exclusive [`StoppedAbiCrossing`] borrow.
pub fn diagnostic_stack_record<'c>(
    crossing: &'c StoppedAbiCrossing<'_>,
    address: carrick_guest_arch::KernelVa,
) -> Option<&'c carrick_el1_abi::NativeDiagnostic> {
    crossing.stack_record::<carrick_el1_abi::NativeDiagnostic>(address)
}

/// Resolve only this CPU's complete aligned kernel-stack record. The address
/// type cannot be passed to the physical table-frame resolver.
pub(crate) fn abi_stack_ptr<T>(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
) -> Option<*mut T> {
    if cpu.raw() >= carrick_el1_abi::EL1_STACK_SLOTS as u32 {
        return None;
    }
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let start = carrick_el1_abi::stack_slot_usable_base(slot.raw() as usize);
    let top = carrick_el1_abi::stack_slot_top(slot.raw() as usize);
    let end = address
        .raw()
        .checked_add(core::mem::size_of::<T>() as u64)?;
    if address.raw() < start
        || end > top
        || !address
            .raw()
            .is_multiple_of(core::mem::align_of::<T>() as u64)
    {
        return None;
    }
    region.record_ptr::<T>(
        usize::try_from(
            address
                .raw()
                .checked_sub(carrick_el1_abi::EL1_REGION_BASE)?,
        )
        .ok()?,
    )
}

/// Authenticate the execution a stopped CPU's lane runs under `ttbr0`.
pub fn stopped_execution(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    ttbr0: u64,
) -> Option<carrick_hal::fork_stock::GrantExecution> {
    let (task, zone) = stopped_records(region, cpu)?;
    root_execution(cpu, task, zone, ttbr0)
}

/// The stopped CPU's current-task record and the carrier's zone tables.
pub fn stopped_records<'a>(
    region: RetainedAbiRegion<'a>,
    cpu: carrick_guest_arch::CpuId,
) -> Option<(
    &'a carrick_el1_abi::CurrentTask,
    &'a carrick_el1_abi::ZoneTables,
)> {
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let task_offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
        + usize::from(slot.raw()) * core::mem::size_of::<carrick_el1_abi::CurrentTask>();
    let task = region.record_ptr::<carrick_el1_abi::CurrentTask>(task_offset)?;
    let zone = region
        .record_ptr::<carrick_el1_abi::ZoneTables>(carrick_el1_abi::EL1_ZONE_OFFSET as usize)?;
    // SAFETY: initialized disjoint fixed ABI records; mutation uses their atomics.
    Some(unsafe { (&*task, &*zone) })
}

/// The lane's issued execution, if `ttbr0` is its installed MM's live root.
pub fn root_execution(
    cpu: carrick_guest_arch::CpuId,
    task: &carrick_el1_abi::CurrentTask,
    zone: &carrick_el1_abi::ZoneTables,
    ttbr0: u64,
) -> Option<carrick_hal::fork_stock::GrantExecution> {
    carrick_hal::fork_stock::GrantExecution::from_stopped_lane(
        cpu,
        carrick_core::entry::binding(&task.execution, &task.mm),
        task.root_generation(),
        zone,
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
        ))?,
    )
}

/// Authenticate the exact released task on a stopped CPU in pending-retirement
/// phase (op 5) independently of its former slot record.
pub fn pending_retirement_child_binding(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
) -> Option<carrick_el1_abi::ExecutionBinding> {
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let (task, zone) = stopped_records(region, cpu)?;
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let source = carrick_el1_abi::BornInZoneSource { zone, slot };
    carrick_core::entry::pending_retirement_matches(binding, source).then_some(binding)
}

/// Authenticate the exact released task on a stopped CPU in retired phase
/// (ops 7 and 10) independently of its former slot record.
pub fn retired_child_binding(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
) -> Option<carrick_el1_abi::ExecutionBinding> {
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let (task, zone) = stopped_records(region, cpu)?;
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let source = carrick_el1_abi::BornInZoneSource { zone, slot };
    carrick_core::entry::retired_matches(binding, source).then_some(binding)
}

/// Queue head summary captured alongside a [`carrick_el1_abi::ArmEntryBindingFatal`] so
/// post-mortem reports show what was queued behind the stopped CPU.
#[derive(Clone, Copy, Debug)]
pub struct StoppedQueueHead {
    pub id: carrick_sched_core::RecordId,
    pub claim: carrick_sched_core::Claim,
    pub identity: carrick_sched_core::ThreadIdentity,
    pub needs_host: bool,
    pub needs_host_first_entry: bool,
}

/// Complete terminal-only observation of a stopped AArch64 CPU's EL1
/// entry-binding fatal, extending [`carrick_el1_abi::ArmEntryBindingFatal`] with the vector
/// frame's syscall ordinal (`x8`) and the slot's installed space and queue head.
#[derive(Clone, Copy, Debug)]
pub struct StoppedEntryBindingFatal {
    pub fatal: carrick_el1_abi::ArmEntryBindingFatal,
    pub saved_x8: u64,
    pub installed_space: u64,
    pub slot_queued: usize,
    pub head_needs_host: bool,
    pub head: Option<StoppedQueueHead>,
}

impl core::fmt::Display for StoppedEntryBindingFatal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} saved_x8={} installed_space={:#x} slot_queued={} head_needs_host={}",
            self.fatal, self.saved_x8, self.installed_space, self.slot_queued, self.head_needs_host
        )?;
        match self.head {
            None => f.write_str(" head=none"),
            Some(head) => write!(
                f,
                " head={} head_claim={:?} head_tid={:#x} head_gen={:#x} head_serial={:#x} head_mm={:#x} head_needs_host_flag={} head_first_entry={}",
                head.id.raw(),
                head.claim,
                head.identity.tid,
                head.identity.generation,
                head.identity.serial,
                head.identity.mm,
                u8::from(head.needs_host),
                u8::from(head.needs_host_first_entry),
            ),
        }
    }
}

/// Single shared terminal-only capture for an ARM EL1 entry-binding fatal:
/// observes the stopped CPU's vector `TrapFrame`, loaded `ExecutionBinding`,
/// zone slot/record state, `saved_x8`, installed space, and queue head without
/// requiring the binding whose failure brought us here.
///
/// Used by both HVF (`carrick-vmm-hvf`) and soft A64 (`carrick-softcpu-aarch64-host`).
pub fn entry_binding_fatal_context(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    registers: carrick_el1_abi::ArmEntryFatalRegisters,
) -> Option<StoppedEntryBindingFatal> {
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let pointer = abi_stack_ptr::<carrick_el1_abi::TrapFrame>(
        region,
        cpu,
        carrick_guest_arch::KernelVa::new(carrick_el1_abi::el1_slot_frame_va(cpu.raw() as usize)),
    )?;
    let (task, zone) = stopped_records(region, cpu)?;
    // SAFETY: `abi_stack_ptr` checked the complete aligned vector frame on
    // this synchronously stopped CPU's retained stack. Other CPUs use
    // disjoint stacks; scheduler record observations below use only atomics.
    let frame = unsafe { &*pointer };
    let fatal = carrick_el1_abi::ArmEntryBindingFatal::capture(
        registers,
        frame,
        carrick_core::entry::binding(&task.execution, &task.mm),
        zone,
        slot,
    );
    let head = zone.runnable_head(slot).map(|id| {
        let rec = zone.record(id);
        StoppedQueueHead {
            id,
            claim: rec.claim(),
            identity: rec.identity(),
            needs_host: rec.needs_host(),
            needs_host_first_entry: rec.needs_host_first_entry(),
        }
    });
    Some(StoppedEntryBindingFatal {
        fatal,
        saved_x8: frame.x[8],
        installed_space: zone.installed_space(slot),
        slot_queued: zone.slot(slot).queued(),
        head_needs_host: zone.head_needs_host(slot),
        head,
    })
}

/// Test support: a retained EL1 region showing one stopped lane, for the
/// crossings every AArch64 carrier serves (the shared rows here and each
/// carrier's own rows over its real stage 2).
#[cfg(any(test, feature = "test-support"))]
pub mod test_lane {
    #![allow(clippy::unwrap_used)]
    use core::sync::atomic::Ordering;

    /// The stopped lane's task, snapshot generation, thread generation and
    /// root context generation.
    pub const TASK: u64 = 41;
    pub const SNAPSHOT: u64 = 11;
    pub const THREAD: u64 = 101;
    pub const ROOT_GENERATION: u64 = 77;

    /// Make the zeroed EL1 region at `region` show CPU `cpu` running MM
    /// `mm`'s issued root under `ttbr0`: the zone publishes and installs
    /// the MM's open space on the CPU's slot, and the CPU's current-task
    /// record names task [`TASK`] at its generations.
    ///
    /// # Safety
    ///
    /// `region` is the base of a zeroed, 16-byte-aligned EL1 region of
    /// `EL1_REGION_SIZE` bytes that the caller exclusively owns.
    pub unsafe fn stopped_lane(region: *mut u8, cpu: u32, mm: u64, ttbr0: u64) {
        // SAFETY: the caller's zeroed retained ABI storage; all zone fields
        // accept zero.
        let zone = unsafe {
            &*region
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let slot = carrick_guest_arch::SlotId::new(cpu as u8);
        let space = zone.spaces.publish_closed(mm, ttbr0, ttbr0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, mm, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, mm, Some(3), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, mm).unwrap();
        let task_offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + cpu as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>();
        // SAFETY: the zeroed current-task record of `cpu`'s slot.
        let task = unsafe {
            &*region
                .add(task_offset)
                .cast::<carrick_el1_abi::CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(TASK as i32),
            carrick_el1_abi::SnapshotGeneration::from_raw(SNAPSHOT),
            1,
        );
        task.mm.key.store(mm, Ordering::Release);
        task.mm.thread_generation.store(THREAD, Ordering::Release);
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(ROOT_GENERATION).unwrap(),
        ));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use core::sync::atomic::Ordering;

    /// A stopped root's terminal record authenticates only on its own CPU's
    /// stack, under its installed MM's live root, for an issued execution,
    /// and names exactly the status the ring wrote.
    #[test]
    fn root_exit_authenticates_only_the_stopped_lane_that_wrote_it() {
        let mut storage = carrick_test_support::TestEl1Region::zeroed();
        let ptr = storage.as_mut_ptr();
        // SAFETY: aligned retained zeroed ABI storage; all zone fields accept zero.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let cpu = carrick_guest_arch::CpuId::new(3);
        let slot = carrick_guest_arch::SlotId::new(3);
        let ttbr = (4 << 48) | 0x90000;
        let space = zone.spaces.publish_closed(5, ttbr, ttbr).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 5, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 5, Some(3), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 5).unwrap();
        let task_offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + 3 * core::mem::size_of::<carrick_el1_abi::CurrentTask>();
        // SAFETY: the zeroed current-task record of slot 3 in the region.
        let task = unsafe { &*ptr.add(task_offset).cast::<carrick_el1_abi::CurrentTask>() };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(5, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        // SAFETY: the test owns the whole region for its lifetime.
        let region = unsafe {
            RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
        };
        assert!(
            stopped_execution(region, cpu, ttbr).is_none(),
            "no root incarnation is published yet"
        );
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(77).unwrap(),
        ));
        let execution = stopped_execution(region, cpu, ttbr).unwrap();
        assert_eq!(execution.binding.generation.raw(), 11);
        assert_eq!(execution.context.generation.raw().get(), 77);
        assert_eq!(execution.context.root.address().raw(), 0x90000);

        let address = carrick_guest_arch::KernelVa::new(carrick_el1_abi::stack_slot_usable_base(3));
        let offset = (address.raw() - carrick_el1_abi::EL1_REGION_BASE) as usize;
        // SAFETY: an aligned record on slot 3's stack, which this test owns.
        unsafe {
            ptr.add(offset)
                .cast::<carrick_core_abi::NativeRootExit>()
                .write(
                    carrick_core_abi::NativeRootExit::new(
                        execution.binding,
                        carrick_sched_core::process::TerminationStatus::exited(7),
                    )
                    .unwrap(),
                );
        }
        // SAFETY: test exclusively owns this stopped CPU's EL1 stack.
        let crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
        let record = root_stack_record(&crossing, address).unwrap();
        assert_eq!(
            record.status_for(execution.binding),
            Some(carrick_sched_core::process::TerminationStatus::exited(7))
        );
        // SAFETY: test exclusively owns CPU 2's stopped EL1 stack.
        let other_crossing =
            unsafe { StoppedAbiCrossing::new(region, carrick_guest_arch::CpuId::new(2)) };
        assert!(
            root_stack_record(&other_crossing, address).is_none(),
            "another CPU's stack never names this record"
        );
        assert!(
            root_stack_record(
                &crossing,
                carrick_guest_arch::KernelVa::new(address.raw() + 4)
            )
            .is_none(),
            "a misaligned record is refused"
        );
        assert!(stopped_execution(region, cpu, ttbr + 4096).is_none());
        assert!(stopped_execution(region, carrick_guest_arch::CpuId::new(2), ttbr).is_none());
        task.execution.generation.store(
            carrick_el1_abi::SnapshotGeneration::UNISSUED,
            Ordering::Release,
        );
        assert!(stopped_execution(region, cpu, ttbr).is_none());
    }

    /// `entry_binding_fatal_context` observes the stopped CPU's vector frame
    /// (`x8` syscall ordinal), loaded binding, installed space, and queued head
    /// even when the binding itself is the failure under investigation.
    #[test]
    fn entry_binding_fatal_context_captures_frame_x8_and_queue_head() {
        let mut storage = carrick_test_support::TestEl1Region::zeroed();
        let ptr = storage.as_mut_ptr();
        // SAFETY: aligned retained zeroed ABI storage; all zone fields accept zero.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let cpu = carrick_guest_arch::CpuId::new(0);
        let slot = carrick_guest_arch::SlotId::new(0);
        let ttbr = (1 << 48) | 0x40000;
        let space = zone.spaces.publish_closed(7, ttbr, ttbr).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 7, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 7, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 7).unwrap();

        let task_offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize;
        // SAFETY: slot 0 CurrentTask in the zeroed region.
        let task = unsafe { &*ptr.add(task_offset).cast::<carrick_el1_abi::CurrentTask>() };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(2572),
            carrick_el1_abi::SnapshotGeneration::from_raw(628),
            1,
        );
        task.mm.key.store(7, Ordering::Release);
        task.mm.thread_generation.store(8, Ordering::Release);

        // Stamp a TrapFrame on slot 0's vector stack with x8 = 124 (sched_yield).
        let frame_va = carrick_el1_abi::el1_slot_frame_va(0);
        let frame_offset = (frame_va - carrick_el1_abi::EL1_REGION_BASE) as usize;
        let mut frame = carrick_el1_abi::TrapFrame {
            slot: 0,
            elr: 0x8800_1234,
            esr: 0x5600_0000,
            ..carrick_el1_abi::TrapFrame::default()
        };
        frame.x[8] = 124;
        // SAFETY: aligned TrapFrame slot on CPU 0's EL1 stack.
        unsafe {
            ptr.add(frame_offset)
                .cast::<carrick_el1_abi::TrapFrame>()
                .write(frame);
        }

        // Queue a sibling record that needs host service on slot 0.
        let queued = zone
            .alloc_host_runnable(carrick_sched_core::ThreadIdentity {
                tid: 2573,
                generation: 99,
                mm: 7,
                serial: 9,
                affinity: 1,
                ..Default::default()
            })
            .unwrap();
        let passes = carrick_sched_core::OwedPasses::new();
        assert!(zone.place_from_host(queued, &passes).is_some());

        // SAFETY: test owns the entire region.
        let region = unsafe {
            RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
        };
        let registers = carrick_el1_abi::ArmEntryFatalRegisters {
            reason: Some(carrick_el1_abi::EntryBindingFatalReason::EntryBinding as u64),
            source_location: Some((804u64 << 32) | 13),
            pc: Some(0x1000),
            lr: Some(0x2000),
            fp: Some(0x3000),
            sp_el0: Some(0x4000),
            sp_el1: Some(0x5000),
            esr_el1: Some(0x5600_0000),
            far_el1: Some(0),
            elr_el1: Some(0x8800_1234),
            spsr_el1: Some(0),
        };
        let ctx = entry_binding_fatal_context(region, cpu, registers).unwrap();
        assert_eq!(ctx.fatal.loaded.task.raw(), 2572);
        assert_eq!(ctx.fatal.loaded.generation.raw(), 628);
        assert_eq!(ctx.fatal.loaded.mm.raw(), 7);
        assert_eq!(ctx.fatal.loaded.thread_generation.raw(), 8);
        assert_eq!(ctx.saved_x8, 124);
        assert_eq!(ctx.installed_space, 7);
        assert_eq!(ctx.slot_queued, 1);
        assert!(ctx.head_needs_host);
        let head = ctx.head.expect("queued head");
        assert_eq!(head.id, queued);
        assert!(head.needs_host);
        let rendered = std::format!("{ctx}");
        assert!(rendered.contains("saved_x8=124"), "{rendered}");
        assert!(rendered.contains("head_needs_host=true"), "{rendered}");
        assert!(rendered.contains("loaded_task=0xa0c"), "{rendered}");
        // Negative witness: an out-of-range CPU index is refused cleanly.
        assert!(
            entry_binding_fatal_context(
                region,
                carrick_guest_arch::CpuId::new(carrick_el1_abi::ZONE_SLOTS as u32),
                registers,
            )
            .is_none()
        );
    }
}
