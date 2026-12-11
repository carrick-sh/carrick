//! Native CPL0 frame and boundary-control transport, shared by the thin image
//! and its KVM bootstrap. No Linux syscall algorithm lives in this adapter.
use carrick_guest_arch::{
    CpuId, GuestIsa, NativeAbi, NativeEntrySnapshot, X86Register, X86Registers,
};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

/// Per-vCPU timer initialization and fallback rate, with the same ABI as one
/// atomic word. Safe callers can construct only the uninitialized state.
///
/// ```compile_fail,E0599
/// use carrick_x86::cpl0_entry::CpuBinding;
/// fn forge_deadline(binding: &CpuBinding) {
///     binding.apic_timer_hz.store(1, core::sync::atomic::Ordering::Release);
/// }
/// ```
#[repr(transparent)]
pub struct ApicTimerStateCell(AtomicU64);

impl ApicTimerStateCell {
    pub const fn uninitialized() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// # Safety
    /// The caller must own the current vCPU binding. Publishing 1 requires
    /// CPUID qualification of TSC-deadline; publishing 2 requires completed
    /// APIC enable; larger values require a measured fallback timer rate.
    pub unsafe fn publish(&self, state: u64) {
        self.0.store(state, Ordering::Release);
    }
}

/// Per-vCPU count of non-zero `IA32_TSC_DEADLINE` (MSR `0x6e0`) timer arms,
/// with the same ABI as one atomic word. Safe callers can construct only the
/// zero count and read it.
///
/// ```compile_fail,E0599
/// use carrick_x86::cpl0_entry::CpuBinding;
/// fn forge_arms(binding: &CpuBinding) {
///     binding.tsc_deadline_arms.store(1, core::sync::atomic::Ordering::Release);
/// }
/// ```
#[repr(transparent)]
pub struct TscDeadlineArmCounter(AtomicU64);

impl TscDeadlineArmCounter {
    pub const fn zero() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// # Safety
    /// The caller must own the current vCPU binding and have just written a
    /// non-zero deadline to `IA32_TSC_DEADLINE` (MSR `0x6e0`).
    pub unsafe fn record_arm(&self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

/// One xAPIC destination published for an issued scheduler CPU slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedApicId(pub u8);

/// Stopped-host publication shared by every CPU binding in one carrier.
pub struct PublishedApicIds {
    entries: [AtomicU16; carrick_sched_core::ZONE_SLOTS],
}

/// The CPL0 image's per-CPU capacity: the retained binding, current-task and
/// control records (one 4 KiB page each at `STRIDE` 512), the shootdown cells
/// and the kernel stacks are laid out for this many CPUs. The live count is
/// the carrier's, chosen at boot from the one neutral host topology source
/// (`carrick_hal::host_guest_cpu_count`, #3585) and published in the carrier
/// capabilities; this only bounds it. A slot at or above the live count never
/// runs, so its shootdown member stays not-running and is never awaited.
/// Each sender owns one request cell, so mutual invalidations never wait for
/// a global request lock.
pub const CPL0_MAX_CPUS: usize = carrick_core_abi::CPL0_IMAGE_CPU_CAPACITY;

pub struct ShootdownRequest {
    pub root: AtomicU64,
    /// Exact MM incarnation that owns `root`; a reused root is a new owner.
    pub mm_key: AtomicU64,
    pub owner_generation: AtomicU64,
    pub generation: AtomicU64,
    pub ack: [AtomicU64; CPL0_MAX_CPUS],
    /// Guest-confirmed drains. Host offline acknowledgement never advances it.
    pub served: [AtomicU64; CPL0_MAX_CPUS],
}

impl ShootdownRequest {
    pub const fn new() -> Self {
        Self {
            root: AtomicU64::new(0),
            mm_key: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            ack: [const { AtomicU64::new(0) }; CPL0_MAX_CPUS],
            served: [const { AtomicU64::new(0) }; CPL0_MAX_CPUS],
        }
    }
}

/// One CPU's live address owner. Odd `revision` means a context switch is in
/// progress; a sender conservatively treats that state as a matching member.
pub struct ShootdownMember {
    pub revision: AtomicU64,
    pub root: AtomicU64,
    pub mm_key: AtomicU64,
    pub owner_generation: AtomicU64,
    /// Published by the host before KVM_RUN, cleared only after a safe CPL3
    /// exit. A stopped member's debt is drained on its next admitted entry.
    pub running: AtomicU32,
}

impl ShootdownMember {
    pub const fn new() -> Self {
        Self {
            revision: AtomicU64::new(0),
            root: AtomicU64::new(0),
            mm_key: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            running: AtomicU32::new(0),
        }
    }

    pub fn publish(&self, root: u64, mm_key: u64, owner_generation: u64) {
        self.revision
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        self.root.store(root, core::sync::atomic::Ordering::Relaxed);
        self.mm_key
            .store(mm_key, core::sync::atomic::Ordering::Relaxed);
        self.owner_generation
            .store(owner_generation, core::sync::atomic::Ordering::Relaxed);
        self.revision
            .fetch_add(1, core::sync::atomic::Ordering::Release);
    }

    pub fn matches_or_changing(&self, root: u64, mm_key: u64, owner_generation: u64) -> bool {
        let first = self.revision.load(core::sync::atomic::Ordering::Acquire);
        if first & 1 != 0 {
            return true;
        }
        let observed = (
            self.root.load(core::sync::atomic::Ordering::Relaxed),
            self.mm_key.load(core::sync::atomic::Ordering::Relaxed),
            self.owner_generation
                .load(core::sync::atomic::Ordering::Relaxed),
        );
        let last = self.revision.load(core::sync::atomic::Ordering::Acquire);
        first != last || observed == (root, mm_key, owner_generation)
    }
}

impl Default for ShootdownRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for ShootdownMember {
    fn default() -> Self {
        Self::new()
    }
}

pub const FIXTURE_HOLD_NONE: u32 = 0;
pub const FIXTURE_HOLD_IPI: u32 = 1;
pub const FIXTURE_HOLD_PUBLISH: u32 = 2;

/// Retained publication shared by the exact CPU bindings in one carrier.
pub struct ShootdownTable {
    pub next_generation: AtomicU64,
    /// KICK-entry generation checks; fixture can prove this happened before
    /// the stopped CPU executes its next user instruction.
    pub kick_checks: [AtomicU64; CPL0_MAX_CPUS],
    /// Fixture-only two-live-CPU start barrier; production ignores it.
    pub fixture_arrived: AtomicU32,
    /// Fixture hook: hold shootdown dispatch or publication until cleared.
    pub fixture_hold_ipi: AtomicU32,
    pub requests: [ShootdownRequest; CPL0_MAX_CPUS],
    pub members: [ShootdownMember; CPL0_MAX_CPUS],
}

impl ShootdownTable {
    pub const fn new() -> Self {
        Self {
            next_generation: AtomicU64::new(0),
            kick_checks: [const { AtomicU64::new(0) }; CPL0_MAX_CPUS],
            fixture_arrived: AtomicU32::new(0),
            fixture_hold_ipi: AtomicU32::new(FIXTURE_HOLD_NONE),
            requests: [const { ShootdownRequest::new() }; CPL0_MAX_CPUS],
            members: [const { ShootdownMember::new() }; CPL0_MAX_CPUS],
        }
    }

    /// A stopped member can still cache this address owner until its next
    /// admitted entry serves every retained request. A sender may publish a
    /// newer request for another owner in the same cell, so compare each
    /// matching member's served generation with every request, not the
    /// request's current owner tuple.
    pub fn owes_context_drain(
        &self,
        context: carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
    ) -> bool {
        use core::sync::atomic::Ordering;
        self.members.iter().enumerate().any(|(slot, member)| {
            member.matches_or_changing(
                context.root.address().raw(),
                context.mm.raw().get(),
                context.generation.raw().get(),
            ) && self.requests.iter().any(|request| {
                let generation = request.generation.load(Ordering::Acquire);
                generation != 0 && request.served[slot].load(Ordering::Acquire) < generation
            })
        })
    }
}

impl Default for ShootdownTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for PublishedApicIds {
    fn default() -> Self {
        Self::new()
    }
}

impl PublishedApicIds {
    pub const fn new() -> Self {
        Self {
            entries: [const { AtomicU16::new(0) }; carrick_sched_core::ZONE_SLOTS],
        }
    }

    pub fn publish(&self, slot: CpuId, apic_id: PublishedApicId) -> bool {
        self.entries.get(slot.raw() as usize).is_some_and(|entry| {
            entry
                .compare_exchange(
                    0,
                    u16::from(apic_id.0) + 1,
                    core::sync::atomic::Ordering::Release,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        })
    }

    pub fn destination(&self, slot: CpuId) -> Option<PublishedApicId> {
        self.entries
            .get(slot.raw() as usize)?
            .load(core::sync::atomic::Ordering::Acquire)
            .checked_sub(1)
            .and_then(|id| u8::try_from(id).ok())
            .map(PublishedApicId)
    }
}

pub const FAULT_DOORBELL_PORT: u16 = 0xc7;
pub const FORWARD_PORT: u16 = 0xc5;
pub const CONTROL_PORT: u16 = 0xc8;
pub const ENTRY_KICK_PORT: u16 = 0xc9;
pub const RETURN_KICK_PORT: u16 = 0xca;
pub const WORK_PORT: u16 = 0xcb;
/// Consume the exact member notice; no pointer or Linux ordinal rides the OUT.
pub const NATIVE_SERVICE_PORT: u16 = 0xd8;
pub const FATAL_PORT: u16 = 0xcc;
pub const YIELD_PORT: u16 = 0xd0;
/// Physical owner-grant submission/receipt boundary; Linux policy stays in CPL0.
/// EAX names the CPU slot; RDI carries the exact selected user address, also
/// for kernel-owned user copies whose target need not equal hardware CR2.
pub const OWNER_GRANT_PORT: u16 = 0xd1;
/// The owner-grant port's settlement op (#1369 slice 3): RDI carries this
/// non-user address instead of a selected one, and RSI the ring-owned
/// `ReturnSettlementDoorbell` record the carrier answers.
pub const OWNER_GRANT_SETTLE_RETURNS: u64 = 0x8000_0000_0000_5e77;
/// Fixture observation only, outside Linux semantic serving.
pub const OBSERVE_NATIVE: u64 = u64::MAX;
/// Fixture observation of the shared kernel's active MMU root.
pub const OBSERVE_MMU_ROOT: u64 = u64::MAX - 1;
/// Fixture observation of the shared kernel allocator.
pub const OBSERVE_ALLOCATOR: u64 = u64::MAX - 2;
/// Fixture request for a local MMU drain of the supplied user page.
pub const OBSERVE_MMU_DRAIN: u64 = u64::MAX - 3;
/// Fixture request for a shared-kernel x86 descriptor protection edit.
pub const OBSERVE_DESCRIPTOR_PROTECT: u64 = u64::MAX - 4;
pub const OBSERVE_DESCRIPTOR_PREPARE_PUBLISH: u64 = u64::MAX - 5;
pub const OBSERVE_SHARED_PREPARED_FAULT: u64 = u64::MAX - 6;
pub const OBSERVE_SHARED_COW_FAULT: u64 = u64::MAX - 7;
pub const OBSERVE_PORTAL_WINDOW: u64 = u64::MAX - 8;
pub const OBSERVE_FORK_TABLE_WINDOW: u64 = u64::MAX - 9;
pub const OBSERVE_RETIRE_REPOINT: u64 = u64::MAX - 10;
pub const OBSERVE_INITIAL_MM: u64 = u64::MAX - 11;

/// Decode vector 14 only after the hardware frame proves CPL3 origin. A
/// reserved-bit fault cannot be repaired by mapping or COW policy.
pub fn decode_user_page_fault(
    error: u64,
    address: u64,
    cs: u64,
) -> Option<carrick_guest_arch::FaultInfo> {
    use carrick_guest_arch::{Access, FaultInfo, UserVa};
    if cs & 3 != 3
        || error & 4 == 0
        || error & (8 | (1 << 5) | (1 << 15)) != 0
        || address >= (1 << 47)
    {
        return None;
    }
    Some(FaultInfo {
        address: UserVa::new(address),
        access: if error & 16 != 0 {
            Access::Execute
        } else if error & 2 != 0 {
            Access::Write
        } else {
            Access::Read
        },
        cause: carrick_guest_arch::FaultCause::from_hardware(error & 1 != 0),
    })
}
pub const OBSERVE_CPL0_UACCESS_SHOOTDOWN: u64 = u64::MAX - 12;
/// Fixture request for the shared COW owner's first write into an armed
/// private 2 MiB user page (#2276).
pub const OBSERVE_SHARED_LARGE_COW_FAULT: u64 = u64::MAX - 13;
/// Supervisor direct-window base mapping low physical RAM into the upper half.
pub const DIRECT_VA: u64 = carrick_el1_abi::X86_CPL0_DIRECT_VA;
/// Retained KVM fixture page-table window; the root is its first page.
pub const FIXTURE_PML4_CAPACITY: u64 = carrick_el1_abi::X86_CPL0_TABLE_ARENA_BYTES;

/// Stack order is enforced by the CPL0 assembly and these compile assertions.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r9: u64,
    pub r8: u64,
    pub r10: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rax: u64,
    pub rcx: u64,
    pub r11: u64,
    pub rsp: u64,
    /// Actual user GPRs, independent of the saved IRET PC and flags above.
    pub user_rcx: u64,
    pub user_r11: u64,
    /// Where the return PC (`rcx`) sits relative to this call's `SYSCALL`
    /// (#2900). The entry assembly pushes zero, after the instruction; a
    /// rewind, a sigreturn, a handler entry or a context restored at its
    /// resume point sets it with the PC. Every capture and rerun reads it.
    pub syscall_position: carrick_guest_arch::SavedSyscallPcWord,
}
const _: () = assert!(core::mem::size_of::<NativeFrame>() == 152);
const _: () = {
    assert!(core::mem::offset_of!(NativeFrame, r15) == 0);
    assert!(core::mem::offset_of!(NativeFrame, r14) == 8);
    assert!(core::mem::offset_of!(NativeFrame, r13) == 16);
    assert!(core::mem::offset_of!(NativeFrame, r12) == 24);
    assert!(core::mem::offset_of!(NativeFrame, rbp) == 32);
    assert!(core::mem::offset_of!(NativeFrame, rbx) == 40);
    assert!(core::mem::offset_of!(NativeFrame, r9) == 48);
    assert!(core::mem::offset_of!(NativeFrame, r8) == 56);
    assert!(core::mem::offset_of!(NativeFrame, r10) == 64);
    assert!(core::mem::offset_of!(NativeFrame, rdx) == 72);
    assert!(core::mem::offset_of!(NativeFrame, rsi) == 80);
    assert!(core::mem::offset_of!(NativeFrame, rdi) == 88);
    assert!(core::mem::offset_of!(NativeFrame, rax) == 96);
    assert!(core::mem::offset_of!(NativeFrame, rcx) == 104);
    assert!(core::mem::offset_of!(NativeFrame, r11) == 112);
    assert!(core::mem::offset_of!(NativeFrame, rsp) == 120);
    assert!(core::mem::offset_of!(NativeFrame, user_rcx) == 128);
    assert!(core::mem::offset_of!(NativeFrame, user_r11) == 136);
    assert!(core::mem::offset_of!(NativeFrame, syscall_position) == 144);
};

impl carrick_guest_arch::SyscallReturnRegisters for NativeFrame {
    const SYSCALL_LEN: u64 = carrick_guest_arch::X86_64_SYSCALL_LEN;
    fn return_pc(&self) -> u64 {
        self.rcx
    }
    fn set_return_pc(&mut self, pc: u64) {
        self.rcx = pc;
    }
    fn set_entry_word(&mut self, entry_word: u64) {
        self.rax = entry_word;
    }
}

impl carrick_guest_arch::SyscallReturnFrame for NativeFrame {
    fn syscall_position(&self) -> Option<carrick_guest_arch::SavedSyscallPc> {
        self.syscall_position.get()
    }
    fn set_syscall_position(&mut self, position: carrick_guest_arch::SavedSyscallPc) {
        self.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(position);
    }
}

impl NativeFrame {
    pub fn snapshot(&self) -> NativeEntrySnapshot<'_, Self> {
        NativeEntrySnapshot {
            isa: GuestIsa::X86_64,
            abi: NativeAbi::X86_64Syscall,
            frame: self,
        }
    }

    /// IRETQ handles all admitted returns, including TF/RF. Reject privileged
    /// flags and non-user targets before constructing the return frame.
    pub fn valid_user_return(&self) -> bool {
        carrick_sched_core::valid_user_return_words(self.rcx, self.rsp, self.r11)
    }

    /// The register carrying `SYSCALL` argument `index` (rdi, rsi, rdx,
    /// r10, r8, r9); an index past the sixth is the sixth.
    pub fn syscall_argument_mut(&mut self, index: u8) -> &mut u64 {
        match index {
            0 => &mut self.rdi,
            1 => &mut self.rsi,
            2 => &mut self.rdx,
            3 => &mut self.r10,
            4 => &mut self.r8,
            _ => &mut self.r9,
        }
    }
}

impl X86Registers for NativeFrame {
    fn read(&self, register: X86Register) -> u64 {
        match register {
            X86Register::Rax => self.rax,
            X86Register::Rbx => self.rbx,
            X86Register::Rcx => self.rcx,
            X86Register::Rdx => self.rdx,
            X86Register::Rsi => self.rsi,
            X86Register::Rdi => self.rdi,
            X86Register::Rbp => self.rbp,
            X86Register::Rsp => self.rsp,
            X86Register::R8 => self.r8,
            X86Register::R9 => self.r9,
            X86Register::R10 => self.r10,
            X86Register::R11 => self.r11,
            X86Register::R12 => self.r12,
            X86Register::R13 => self.r13,
            X86Register::R14 => self.r14,
            X86Register::R15 => self.r15,
        }
    }
}

/// Convert the issued CPU domain to the bounded scheduler slot domain.
pub fn checked_scheduler_slot(cpu: CpuId) -> Option<carrick_sched_core::SlotId> {
    Some(carrick_sched_core::SlotId::new(
        u8::try_from(cpu.raw()).ok()?,
    ))
}

/// Per-vCPU supervisor binding, private to this entry/bootstrap (not a change
/// to the common ABI). SWAPGS accesses only its first three words.
#[repr(C)]
pub struct CpuBinding {
    pub kernel_stack: u64,
    pub user_stack: u64,
    pub self_address: u64,
    pub task_address: u64,
    pub counters_address: u64,
    pub entry_kick: AtomicU32,
    pub return_kick: AtomicU32,
    pub entries: AtomicU64,
    pub publications: AtomicU64,
    pub completions: AtomicU64,
    pub captured_stack: AtomicU64,
    /// Private hardware witness binding; zero in normal M2 entry. This is
    /// retained CPL0 control transport, not common task/scheduler authority.
    pub scheduler_witness: AtomicU64,
    /// The scheduler slot issued by the stopped-host CPL0 bootstrap.
    pub cpu_slot: u32,
    /// KVM_GET_TSC_KHZ converted to hertz; zero means no qualified clock.
    pub tsc_hz: AtomicU64,
    /// Shared slot-indexed APIC routing table, retained until all vCPUs stop.
    pub wake_routes_address: u64,
    /// Local timer state: 0 before APIC enable, 1 for qualified TSC-deadline
    /// mode, 2 for enabled xAPIC before rate measurement, otherwise the
    /// measured xAPIC hertz. The binding is new for each vCPU incarnation.
    pub apic_timer_hz: ApicTimerStateCell,
    /// Coalesced native interrupt reasons awaiting the shared scheduler.
    /// The IRQ entry publishes here before completing the xAPIC ISR.
    pub pending_irqs: AtomicU32,
    /// Retained per-sender shootdown table, published before any vCPU runs.
    pub shootdown_table_address: u64,
    /// Per-CPU fault custody. The outer frame stays on its TSS entry stack.
    pub fault_active: AtomicU64,
    pub fault_frame: AtomicU64,
    pub fault_address: AtomicU64,
    pub fault_reason: AtomicU64,
    /// Exact MM owner generation of this CPU's active root, published on
    /// every context install. Zero refuses shootdown authentication.
    pub mm_owner_generation: AtomicU64,
    /// Last invalidation generation drained by this CPU for its active root.
    pub last_seen_generation: AtomicU64,
    /// Carrier-issued region publication; installed before any guest entry.
    pub file_region: carrick_el1_abi::FileRegionBinding,
    /// This CPU's CR4, read from hardware once by its first CPL0 user
    /// access; zero until then (CR4.PAE makes a live long-mode CR4 nonzero).
    /// The stopped host programs CR4 before the vCPU's first instruction and
    /// the guest kernel never writes it, so the snapshot stays exact. Under
    /// SVM every `mov reg, cr4` is an intercepted VM exit (#2679).
    pub cr4_snapshot: AtomicU64,
    /// Reschedule IPIs this CPU owes, one bit per target slot: each found
    /// the ICR still sending this CPU's previous IPI (#3083). Contention,
    /// never fatal: the sender resends each once at its next delivery point
    /// (its next send, an idle pass, a return to user, an interrupt).
    pub owed_resched: [AtomicU64; carrick_sched_core::ZONE_SLOT_WORDS],
    /// The bound clock's reading at the start of the first ICR operation
    /// of this CPU that found its ICR busy since the APIC last accepted one
    /// of its commands; zero for none (#3083). An ICR operation that fails
    /// having started more than the bound past it is a broken local APIC.
    pub icr_failing_since: AtomicU64,
    /// Exact count of non-zero `IA32_TSC_DEADLINE` (MSR `0x6e0`) writes this
    /// vCPU executed (#3915). Zero-value disarms are excluded.
    pub tsc_deadline_arms: TscDeadlineArmCounter,
}
const _: () = {
    assert!(core::mem::size_of::<ApicTimerStateCell>() == 8);
    assert!(core::mem::align_of::<ApicTimerStateCell>() == 8);
    assert!(core::mem::size_of::<TscDeadlineArmCounter>() == 8);
    assert!(core::mem::align_of::<TscDeadlineArmCounter>() == 8);
    assert!(core::mem::offset_of!(CpuBinding, kernel_stack) == 0);
    assert!(core::mem::offset_of!(CpuBinding, user_stack) == 8);
    assert!(core::mem::offset_of!(CpuBinding, self_address) == 16);
    assert!(core::mem::offset_of!(CpuBinding, cpu_slot) == 88);
    assert!(core::mem::offset_of!(CpuBinding, apic_timer_hz) == 112);
    assert!(core::mem::offset_of!(CpuBinding, fault_active) == 136);
    assert!(core::mem::offset_of!(CpuBinding, fault_frame) == 144);
    assert!(core::mem::offset_of!(CpuBinding, fault_address) == 152);
    assert!(core::mem::offset_of!(CpuBinding, fault_reason) == 160);
    assert!(core::mem::offset_of!(CpuBinding, tsc_deadline_arms) == 264);
};

carrick_core_abi::shared_layout!(ShootdownRequest {
    root,
    mm_key,
    owner_generation,
    generation,
    ack,
    served
});
carrick_core_abi::shared_layout!(ShootdownMember {
    revision,
    root,
    mm_key,
    owner_generation,
    running
});
carrick_core_abi::shared_layout!(ShootdownTable {
    next_generation,
    kick_checks,
    fixture_arrived,
    fixture_hold_ipi,
    requests,
    members
});
carrick_core_abi::shared_layout!(PublishedApicIds { entries });
carrick_core_abi::shared_layout!(CpuBinding {
    kernel_stack,
    user_stack,
    self_address,
    task_address,
    counters_address,
    entry_kick,
    return_kick,
    entries,
    publications,
    completions,
    captured_stack,
    scheduler_witness,
    cpu_slot,
    tsc_hz,
    wake_routes_address,
    apic_timer_hz,
    pending_irqs,
    shootdown_table_address,
    fault_active,
    fault_frame,
    fault_address,
    fault_reason,
    mm_owner_generation,
    last_seen_generation,
    file_region,
    cr4_snapshot,
    owed_resched,
    icr_failing_since,
    tsc_deadline_arms,
});

mod admission {
    /// Sealed: only this file's [`super::X86Cpl0SharedLayout`] declaration
    /// implements it.
    pub trait Admitted<T: ?Sized> {}
}

/// `Self` (only [`X86Cpl0SharedLayout`]) admits record `T` into the CPL0
/// image's layout identity. Sealed: no other crate can admit a record.
/// ```compile_fail,E0277
/// use carrick_x86::cpl0_entry::{AdmitsCpl0Record, X86Cpl0SharedLayout};
/// struct Forged(u64);
/// fn admitted<L: AdmitsCpl0Record<Forged>>() {}
/// admitted::<X86Cpl0SharedLayout>();
/// ```
/// Nor can another crate implement the seal to admit its own record:
/// ```compile_fail,E0603
/// struct Forged(u64);
/// impl carrick_x86::cpl0_entry::admission::Admitted<Forged>
///     for carrick_x86::cpl0_entry::X86Cpl0SharedLayout
/// {
/// }
/// ```
pub trait AdmitsCpl0Record<T: ?Sized>: admission::Admitted<T> {}
impl<T: ?Sized, L: admission::Admitted<T>> AdmitsCpl0Record<T> for L {}
/// A contiguous run of admitted records is admitted: its element layout is.
impl<T, const N: usize> admission::Admitted<[T; N]> for X86Cpl0SharedLayout where
    X86Cpl0SharedLayout: admission::Admitted<T>
{
}

/// THE layout identity a CPL0 image embeds and the host admits (#3680):
/// the EL1 ABI records' hash, this image's per-CPU capacity, and every
/// record the host and the image share in the CPL0 metadata window. A
/// host accessor maps a shared record only when this type admits it, so
/// a record outside the identity does not compile; an image built with
/// another `CPL0_MAX_CPUS` carries another shootdown table, hence
/// another identity, and is refused before entry.
pub struct X86Cpl0SharedLayout;

carrick_core_abi::admitted_layout! {
    X86Cpl0SharedLayout = carrick_core_abi::fold_layout(
        carrick_el1_abi::EL1_ABI_LAYOUT_HASH,
        &[CPL0_MAX_CPUS as u64],
    );
    sealed by admission::Admitted;
    [
        ShootdownTable,
        ShootdownRequest,
        ShootdownMember,
        PublishedApicIds,
        CpuBinding,
        carrick_el1_abi::CurrentTask,
        carrick_el1_abi::Counters,
        carrick_el1_abi::ThreadControlSlot,
        carrick_el1_abi::ThreadLifecyclePage,
        carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>,
    ]
}

/// The admitted layout identity of a CPL0 image built from this source.
pub const X86_CPL0_LAYOUT_HASH: u64 =
    <X86Cpl0SharedLayout as carrick_core_abi::SharedLayout>::LAYOUT_HASH;

const _: () = {
    let actual = carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS;
    let expected = [16u64, 8, 0, 8];
    assert!(actual[0] == expected[0]);
    assert!(actual[1] == expected[1]);
    assert!(actual[2] == expected[2]);
    assert!(actual[3] == expected[3]);
    assert!(
        carrick_sched_core::ZoneTables::<carrick_sched_core::ParkedContextWords>::process_alarm_offset()
            == carrick_sched_core::ZoneTables::<carrick_sched_core::ParkedContextWords>::carrier_capabilities_offset()
                + 32
    );
    // #3855: the residency segment index's layout and encoding, folded into
    // this identity through `EL1_ABI_LAYOUT_HASH`, pinned literally here.
    let index = carrick_core_abi::mm::FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS;
    let pinned: [u64; 12] = [
        144,
        152,
        4,
        65_536,
        15,
        10,
        0xd6e8_feb8_6659_fd93,
        0xa076_1d64_78bd_642f,
        0xe703_7ed1_a0b4_28db,
        0x9e37_79b9_7f4a_7c15,
        32,
        29,
    ];
    let mut fact = 0;
    while fact < pinned.len() {
        assert!(index[fact] == pinned[fact]);
        fact += 1;
    }
    assert!(carrick_core_abi::mm::FRAME_GRANT_PROTOCOL_VERSION == 6);
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use carrick_guest_arch::{SavedSyscallPc, SyscallReturnFrame};

    #[test]
    fn stopped_member_retains_exact_owner_drain_until_served() {
        use super::ShootdownTable;
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        use core::num::NonZeroU64;
        use core::sync::atomic::Ordering;

        let context = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x80_0000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::new(0x8000_0000_0000_0101).unwrap()),
            generation: ContextGeneration::new(NonZeroU64::new(0x7000_0000_0000_0202).unwrap()),
        };
        let table = ShootdownTable::new();
        table.members[1].publish(
            context.root.address().raw(),
            context.mm.raw().get(),
            context.generation.raw().get(),
        );
        let request = &table.requests[0];
        request
            .root
            .store(context.root.address().raw(), Ordering::Relaxed);
        request
            .mm_key
            .store(context.mm.raw().get(), Ordering::Relaxed);
        request
            .owner_generation
            .store(context.generation.raw().get(), Ordering::Relaxed);
        request.generation.store(9, Ordering::Release);
        assert!(table.owes_context_drain(context));
        // The sender's next publication can replace A's owner tuple before
        // the stopped member serves A. The higher generation remains debt.
        request
            .mm_key
            .store(0x8000_0000_0000_0303, Ordering::Relaxed);
        request.generation.store(10, Ordering::Release);
        assert!(table.owes_context_drain(context));
        request.served[1].store(9, Ordering::Release);
        assert!(table.owes_context_drain(context));
        request.served[1].store(10, Ordering::Release);
        assert!(!table.owes_context_drain(context));
    }
    /// #1756 S1 resume token: an x86 operation resumes at its 2-byte
    /// `SYSCALL`, which the native dispatch frame's `operation_resume_pc`
    /// and `restart_syscall` hooks both take from here. A fresh trap is after
    /// its `SYSCALL`; a second rewind keeps the PC on it (#2900).
    #[test]
    fn syscall_resume_pc_rewinds_rcx_by_the_syscall_length_once() {
        let mut frame = super::NativeFrame {
            rcx: 0x40_1007,
            rax: 0x1234,
            rdi: 3,
            ..Default::default()
        };
        assert_eq!(frame.syscall_position(), Some(SavedSyscallPc::AfterSyscall));
        assert_eq!(frame.syscall_pc(), Some(0x40_1005));
        assert_eq!(frame.rewind_to_syscall(), Some(0x40_1005));
        assert_eq!(frame.rewind_to_syscall(), Some(0x40_1005));
        assert_eq!(frame.rcx, 0x40_1005);
        assert_eq!(frame.syscall_position(), Some(SavedSyscallPc::AtSyscall));
        assert_eq!((frame.rax, frame.rdi), (0x1234, 3));
    }
    /// #2872, #2900: the x86 signal machine's `SA_RESTART` rerun reads where
    /// the frame's own PC sits. A frame at its `SYSCALL` keeps RCX there;
    /// one after it rewinds exactly once.
    #[test]
    fn sa_restart_rerun_keeps_an_at_syscall_rcx_on_its_syscall() {
        sa_restart_reruns_interrupted_syscall_once(SavedSyscallPc::AtSyscall);
    }
    #[test]
    fn sa_restart_rerun_rewinds_an_after_syscall_rcx_once() {
        sa_restart_reruns_interrupted_syscall_once(SavedSyscallPc::AfterSyscall);
    }
    fn sa_restart_reruns_interrupted_syscall_once(position: SavedSyscallPc) {
        const SYSCALL: u64 = 0x42_8bb5;
        const WAIT4: u64 = 61;
        let saved_pc = match position {
            SavedSyscallPc::AtSyscall => SYSCALL,
            SavedSyscallPc::AfterSyscall => SYSCALL + 2,
        };
        // The interrupted call's entry context: always saved after its
        // SYSCALL. Its label says nothing about the frame now rerun.
        let mut original = carrick_sched_core::ParkedContextWords::ZERO;
        original.frame[10] = WAIT4; // saved RAX
        original.replace_saved_pc(SYSCALL + 2, SavedSyscallPc::AfterSyscall);
        // The interrupted wait answered EINTR in RAX; RCX is where the
        // frame says.
        let mut frame = super::NativeFrame {
            rcx: saved_pc,
            rax: 4u64.wrapping_neg(), // -EINTR
            rdi: 7,
            ..Default::default()
        };
        frame.set_syscall_position(position);
        assert!(carrick_guest_arch::rerun_interrupted_syscall(
            &mut frame, &original
        ));
        assert_eq!(
            frame.rcx, SYSCALL,
            "the rerun enters the interrupted SYSCALL itself, exactly once ({position:?})"
        );
        assert_eq!(frame.syscall_position(), Some(SavedSyscallPc::AtSyscall));
        assert_eq!((frame.rax, frame.rdi), (WAIT4, 7));
        // A second rerun of the same frame (a retried SA_RESTART) stays put.
        assert!(carrick_guest_arch::rerun_interrupted_syscall(
            &mut frame, &original
        ));
        assert_eq!(frame.rcx, SYSCALL);
    }
    #[test]
    fn scheduler_slot_conversion_rejects_unissued_high_bits() {
        use super::checked_scheduler_slot;
        use carrick_guest_arch::CpuId;
        assert_eq!(
            checked_scheduler_slot(CpuId::new(0)).map(|slot| slot.raw()),
            Some(0)
        );
        assert_eq!(
            checked_scheduler_slot(CpuId::new(255)).map(|slot| slot.raw()),
            Some(255)
        );
        assert!(checked_scheduler_slot(CpuId::new(256)).is_none());
        assert!(checked_scheduler_slot(CpuId::new(u32::MAX)).is_none());
    }
    #[test]
    fn user_page_fault_decodes_only_cpl3_access_with_valid_error_bits() {
        use carrick_guest_arch::{Access, UserVa};
        let write = super::decode_user_page_fault(0b111, 0x7fff_e000, 0x1b).unwrap();
        assert_eq!(write.address, UserVa::new(0x7fff_e000));
        assert_eq!(write.access, Access::Write);
        assert_eq!(write.cause, carrick_guest_arch::FaultCause::Permission);
        let execute = super::decode_user_page_fault(0b10100, 0x400000, 0x1b).unwrap();
        assert_eq!(execute.access, Access::Execute);
        assert_eq!(execute.cause, carrick_guest_arch::FaultCause::Translation);
        assert!(super::decode_user_page_fault(0b111, 0x7fff_e000, 8).is_none());
        assert!(super::decode_user_page_fault(0b011, 0x7fff_e000, 0x1b).is_none());
        assert!(super::decode_user_page_fault(0b1111, 0x7fff_e000, 0x1b).is_none());
        assert!(super::decode_user_page_fault(7 | (1 << 5), 0x400000, 0x1b).is_none());
        assert!(super::decode_user_page_fault(7 | (1 << 15), 0x400000, 0x1b).is_none());
        assert!(super::decode_user_page_fault(0b111, 1 << 47, 0x1b).is_none());
    }

    use super::*;
    #[test]
    fn apic_routes_cover_every_issued_carrier_slot() {
        let routes = PublishedApicIds::new();
        assert!(routes.publish(CpuId::new(2), PublishedApicId(7)));
        assert_eq!(routes.destination(CpuId::new(2)), Some(PublishedApicId(7)));
        assert!(routes.publish(CpuId::new(255), PublishedApicId(0)));
        assert_eq!(
            routes.destination(CpuId::new(255)),
            Some(PublishedApicId(0))
        );
        assert_eq!(routes.destination(CpuId::new(256)), None);
    }
    fn decode(frame: &NativeFrame) -> carrick_personality_linux::entry::CanonicalCall {
        carrick_personality_linux::entry::decode_x86_snapshot(frame.snapshot()).unwrap()
    }
    #[test]
    fn native_entry_keeps_full_width_opaque_head() {
        for head in [0, 0x0000_1234_0000_a000, 0x8000_5678_0000_a000, u64::MAX] {
            let frame = NativeFrame {
                rax: 273,
                rdi: head,
                rsi: 24,
                ..Default::default()
            };
            assert_eq!(decode(&frame).args[0], head, "opaque head {head:#018x}");
        }
    }

    #[test]
    fn native_entry_keeps_full_width_robust_list_length() {
        let frame = NativeFrame {
            rax: 273,
            rdi: 0,
            rsi: 0x1_0000_0018,
            ..Default::default()
        };
        assert_eq!(decode(&frame).args[1], 0x1_0000_0018);
    }

    #[test]
    fn native_entry_keeps_arguments_number_and_captured_stack() {
        let frame = NativeFrame {
            rax: 273,
            rdi: 1,
            rsi: 24,
            rdx: 3,
            r10: 4,
            r8: 5,
            r9: 6,
            rsp: 0x31fe8,
            ..Default::default()
        };
        let call = decode(&frame);
        assert_eq!(call.isa, GuestIsa::X86_64);
        assert_eq!(call.native.raw(), 273);
        assert_eq!(call.canonical.raw(), 99);
        assert_eq!(call.args, [1, 24, 3, 4, 5, 6]);
        assert_eq!(call.stack.raw(), frame.rsp);
        // Native 99 is sysinfo, whose canonical number is 179. The full
        // x86 table now decodes it instead of treating it as unsupported.
        assert_eq!(
            decode(&NativeFrame { rax: 99, ..frame }).canonical.raw(),
            179
        );
    }
    #[test]
    fn iret_return_rejects_noncanonical_targets_and_privileged_flags() {
        let valid = NativeFrame {
            rcx: 0x10000,
            rsp: 0x31fe8,
            r11: 0x202,
            ..Default::default()
        };
        assert!(valid.valid_user_return());
        for target in [0, 1 << 47, u64::MAX] {
            assert!(
                !NativeFrame {
                    rcx: target,
                    ..valid
                }
                .valid_user_return()
            );
            assert!(
                !NativeFrame {
                    rsp: target,
                    ..valid
                }
                .valid_user_return()
            );
        }
        for mask in [3 << 12, 1 << 14, 1 << 17, 1 << 19, 1 << 20] {
            assert!(
                !NativeFrame {
                    r11: valid.r11 | mask,
                    ..valid
                }
                .valid_user_return()
            );
        }
        assert!(!NativeFrame { r11: 0, ..valid }.valid_user_return());
        // These require IRETQ; there is no unsafe SYSRET alternate path.
        assert!(
            NativeFrame {
                r11: valid.r11 | (1 << 8) | (1 << 16),
                ..valid
            }
            .valid_user_return()
        );
    }
}
