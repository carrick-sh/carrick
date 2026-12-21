//! CPL0 APIC and interrupt-mask projection.

use super::{ArchError, X86Backend, interrupts};
use carrick_guest_arch::{
    AddressContext, ContextGeneration, CounterFrequency, CounterTick, CpuId, CpuTarget, Deadline,
    InterruptAck, InterruptBackend, InterruptReason, MmGeneration, RootGpa, WakeToken,
};
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

/// Sentinel recorded in [`SHOOTDOWN_DRAINED_MM`] when more than one MM drained
/// on a CPU before its safe notification boundary: notifies all live MMs.
const DRAINED_ALL_MMS: u64 = u64::MAX;

/// Per-CPU record of whether `IA32_TSC_DEADLINE` (MSR `0x6e0`) was last
/// written non-zero by [`X86Backend::arm_timer`]. Cleared when
/// `enable_tsc_deadline()` runs and when `arm_timer(None)` writes zero.
///
/// Only non-zero arms advance it to `true`, so a stale pending `TIMER_VECTOR`
/// from an earlier arm can never hide a disarm of a newer deadline.
static TSC_DEADLINE_ARMED: [AtomicBool; super::context::native::CPL0_MAX_CPUS] =
    [const { AtomicBool::new(false) }; super::context::native::CPL0_MAX_CPUS];

/// Per-CPU lock-free record of MM(s) whose shootdown debt this CPU just
/// drained via `service_shootdowns`, `install_maintenance_root`, or
/// `install_address_context`. Never locks `ZoneTables` inside `service_shootdowns`
/// (which also runs under `masked_wait_relax`); safe CPL0 boundaries drain
/// this cell and notify `ObjectWaitKey::reservation_pool(carrier)` to wake
/// waiters parked on vacated-slot reuse.
static SHOOTDOWN_DRAINED_MM: [AtomicU64; super::context::native::CPL0_MAX_CPUS] =
    [const { AtomicU64::new(0) }; super::context::native::CPL0_MAX_CPUS];

fn record_shootdown_drained(slot: usize, mm: NonZeroU64) {
    let Some(cell) = SHOOTDOWN_DRAINED_MM.get(slot) else {
        return;
    };
    let value = mm.get();
    let mut current = cell.load(Ordering::Relaxed);
    loop {
        let next = if current == 0 || current == value {
            value
        } else {
            DRAINED_ALL_MMS
        };
        if current == next {
            return;
        }
        match cell.compare_exchange_weak(current, next, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

/// Fast lock-free check whether `slot` recorded a drained shootdown since its
/// last safe notification boundary.
pub fn has_shootdown_drained(slot: usize) -> bool {
    SHOOTDOWN_DRAINED_MM
        .get(slot)
        .is_some_and(|cell| cell.load(Ordering::Relaxed) != 0)
}

/// Take the drained MM(s) recorded for `slot`: `None` if nothing drained,
/// `Some(Some(mm))` for one exact MM, `Some(None)` if multiple MMs drained.
pub fn take_shootdown_drained(slot: usize) -> Option<Option<NonZeroU64>> {
    let cell = SHOOTDOWN_DRAINED_MM.get(slot)?;
    if cell.load(Ordering::Relaxed) == 0 {
        return None;
    }
    match cell.swap(0, Ordering::AcqRel) {
        0 => None,
        DRAINED_ALL_MMS => Some(None),
        raw => Some(NonZeroU64::new(raw)),
    }
}

fn shootdown_table(
    binding: &super::context::native::CpuBinding,
) -> Result<&'static super::context::native::ShootdownTable, ArchError> {
    if binding.shootdown_table_address == 0 {
        return Err(ArchError::Unbound);
    }
    // SAFETY: stopped KVM bootstrap initialized the supervisor-only table
    // before either vCPU ran and retains it until both vCPUs retire.
    Ok(unsafe {
        &*(binding.shootdown_table_address as *const super::context::native::ShootdownTable)
    })
}

pub(crate) fn current_address_owner(
    binding: &super::context::native::CpuBinding,
) -> Result<AddressContext<RootGpa>, ArchError> {
    let root = super::mmu::hardware_live_root()?;
    if binding.task_address == 0 {
        return Err(ArchError::Unbound);
    }
    // SAFETY: the admitted binding retains its exact task record until the
    // host stops this vCPU; the MM key is atomically published before entry.
    let task = unsafe { &*(binding.task_address as *const carrick_el1_abi::CurrentTask) };
    let mm = NonZeroU64::new(task.mm.key.load(Ordering::Acquire)).ok_or(ArchError::Unbound)?;
    let generation = NonZeroU64::new(binding.mm_owner_generation.load(Ordering::Acquire))
        .ok_or(ArchError::Unbound)?;
    Ok(AddressContext {
        root,
        mm: MmGeneration::new(mm),
        generation: ContextGeneration::new(generation),
    })
}

/// Install a new x86 address owner and publish its exact member identity as
/// one transition. Senders treat an odd revision as potentially matching.
pub(crate) fn install_address_context(context: AddressContext<RootGpa>) -> Result<(), ArchError> {
    super::mmu::hardware_live_root()?;
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let slot = binding.cpu_slot as usize;
    let table = shootdown_table(binding)?;
    let member = table.members.get(slot).ok_or(ArchError::Unbound)?;
    if binding.task_address == 0 {
        return Err(ArchError::Unbound);
    }
    // SAFETY: this CPU's stopped-host binding retains the current task.
    // Update the task's active MM identity to match the installed context.
    let task = unsafe { &*(binding.task_address as *const carrick_el1_abi::CurrentTask) };
    let old_mm = member.mm_key.load(Ordering::Relaxed);
    task.mm.key.store(context.mm.raw().get(), Ordering::Release);
    member.revision.fetch_add(1, Ordering::AcqRel);
    // Snapshot every sender's published generation *before* MOV CR3 so only
    // requests already visible ahead of the hardware TLB flush are marked
    // served. Without advancing `served[slot]` here, a CPU switching back from
    // the maintenance root would advertise `member == context` with a stale
    // `served[slot] < generation` until its next fault or IRQ.
    let generations: [u64; super::context::native::CPL0_MAX_CPUS] =
        core::array::from_fn(|i| table.requests[i].generation.load(Ordering::Acquire));
    // SAFETY: the authenticated context owns a retained supervisor mapping;
    // PCID/PGE were rejected above, so MOV CR3 flushes local translations.
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) context.root.address().raw(),
            options(nostack, preserves_flags)
        )
    };
    let mut advanced = false;
    for (request, generation) in table.requests.iter().zip(generations) {
        if generation != 0 {
            if request.served[slot].fetch_max(generation, Ordering::Release) < generation {
                advanced = true;
            }
            request.ack[slot].fetch_max(generation, Ordering::Release);
        }
    }
    binding
        .mm_owner_generation
        .store(context.generation.raw().get(), Ordering::Release);
    let mut current_gen = 0;
    for (request, generation) in table.requests.iter().zip(generations) {
        if request.root.load(Ordering::Acquire) == context.root.address().raw()
            && request.mm_key.load(Ordering::Acquire) == context.mm.raw().get()
            && request.owner_generation.load(Ordering::Acquire) == context.generation.raw().get()
        {
            current_gen = current_gen.max(generation);
        }
    }
    binding
        .last_seen_generation
        .store(current_gen, Ordering::Release);
    member
        .root
        .store(context.root.address().raw(), Ordering::Relaxed);
    member
        .mm_key
        .store(context.mm.raw().get(), Ordering::Relaxed);
    member
        .owner_generation
        .store(context.generation.raw().get(), Ordering::Relaxed);
    member.revision.fetch_add(1, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
    let concurrent_request = table.requests.iter().any(|request| {
        let generation = request.generation.load(Ordering::Acquire);
        generation != 0 && request.served[slot].load(Ordering::Acquire) < generation
    });
    if advanced {
        if let Some(prev) = NonZeroU64::new(old_mm)
            && prev != context.mm.raw()
        {
            record_shootdown_drained(slot, prev);
        }
        record_shootdown_drained(slot, context.mm.raw());
    } else if concurrent_request
        && let Some(prev) = NonZeroU64::new(old_mm)
        && prev != context.mm.raw()
    {
        // A shootdown arrived while `member.revision` was odd; now that this
        // CPU has published `context.mm != prev`, it no longer owes `prev`.
        record_shootdown_drained(slot, prev);
    }
    Ok(())
}

/// A root page through its retained supervisor alias (direct window or
/// initial-extent alias), bounds-checked by the shared table-alias rule.
fn direct_root(root: RootGpa) -> Result<&'static [u64; 512], ArchError> {
    let alias = carrick_el1_abi::x86_cpl0_table_alias(root.address()).ok_or(ArchError::Unbound)?;
    // SAFETY: boot retains this alias over the aligned page; root pages are
    // only read here, and shared supervisor entries never move.
    Ok(unsafe { &*(alias.raw() as *const [u64; 512]) })
}

/// Leave every process root for the carrier's maintenance root, which holds
/// only the shared supervisor branches. The caller then releases the slot's
/// installed space: from that point this CPU caches and walks no table of
/// any MM, so a retired MM's tables may be cleared and reissued.
pub fn install_maintenance_root(maintenance: RootGpa) -> Result<(), ArchError> {
    let live = super::mmu::hardware_live_root()?;
    // The maintenance root is a copy of the shared supervisor entries taken
    // when fork stock was installed; refuse it if they changed since.
    if !carrick_mmu_core::x86::owner_mmu::maintenance_root_matches(
        direct_root(live)?,
        direct_root(maintenance)?,
    ) {
        return Err(ArchError::Unbound);
    }
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let slot = binding.cpu_slot as usize;
    let table = shootdown_table(binding)?;
    let member = table.members.get(slot).ok_or(ArchError::Unbound)?;
    let old_mm = member.mm_key.load(Ordering::Relaxed);
    member.revision.fetch_add(1, Ordering::AcqRel);
    let generations: [u64; super::context::native::CPL0_MAX_CPUS] =
        core::array::from_fn(|i| table.requests[i].generation.load(Ordering::Acquire));
    // SAFETY: the carrier retains the maintenance root's shared supervisor
    // branches for the VM lifetime; PCID/PGE were rejected above, so MOV CR3
    // drains every local translation of the previous root.
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) maintenance.address().raw(),
            options(nostack, preserves_flags)
        )
    };
    let mut advanced = false;
    for (request, generation) in table.requests.iter().zip(generations) {
        if generation != 0 {
            if request.served[slot].fetch_max(generation, Ordering::Release) < generation {
                advanced = true;
            }
            request.ack[slot].fetch_max(generation, Ordering::Release);
        }
    }
    // No MM is installed: no shootdown sender waits for this CPU.
    member.root.store(0, Ordering::Relaxed);
    member.mm_key.store(0, Ordering::Relaxed);
    member.owner_generation.store(0, Ordering::Relaxed);
    member.revision.fetch_add(1, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
    let concurrent_request = table.requests.iter().any(|request| {
        let generation = request.generation.load(Ordering::Acquire);
        generation != 0 && request.served[slot].load(Ordering::Acquire) < generation
    });
    if (advanced || concurrent_request)
        && let Some(prev) = NonZeroU64::new(old_mm)
    {
        record_shootdown_drained(slot, prev);
    }
    Ok(())
}

fn publish_root_request(
    context: AddressContext<RootGpa>,
    table: &super::context::native::ShootdownTable,
    slot: usize,
) -> Result<u64, ArchError> {
    let request = table.requests.get(slot).ok_or(ArchError::Unbound)?;
    let generation = table
        .next_generation
        .fetch_add(1, Ordering::AcqRel)
        .checked_add(1)
        .filter(|generation| *generation != 0)
        .ok_or(ArchError::Unbound)?;
    request
        .root
        .store(context.root.address().raw(), Ordering::Relaxed);
    request
        .mm_key
        .store(context.mm.raw().get(), Ordering::Relaxed);
    request
        .owner_generation
        .store(context.generation.raw().get(), Ordering::Relaxed);
    request.generation.store(generation, Ordering::Release);
    Ok(generation)
}

/// Service all published sender generations on this CPU. This is also called
/// from a sender's wait loop, so two CPUs invalidating each other cannot deadlock
/// with IF masked. A context install always MOV CR3, closing a switch race.
pub fn service_shootdowns() -> Result<(), ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let slot = binding.cpu_slot as usize;
    let table = shootdown_table(binding)?;
    if slot >= table.requests.len() {
        return Err(ArchError::Unbound);
    }
    let mut drained_mm: Option<NonZeroU64> = None;
    for request in &table.requests {
        let generation = request.generation.load(Ordering::Acquire);
        if generation == 0 || request.served[slot].load(Ordering::Acquire) >= generation {
            continue;
        }
        let root = request.root.load(Ordering::Relaxed);
        let mm_key = request.mm_key.load(Ordering::Relaxed);
        let owner_generation = request.owner_generation.load(Ordering::Relaxed);
        if root == 0 || mm_key == 0 || owner_generation == 0 {
            return Err(ArchError::Unbound);
        }
        let live = current_address_owner(binding)?;
        // A sender may replace an older request for another MM before this
        // stopped member reenters. Its served generation still trails the
        // newer request, but the old owner tuple is gone. Reload the member's
        // current CR3 even when the latest tuple differs: this drains any
        // translation retained from the overwritten request before it can
        // acknowledge the newer generation or touch user memory.
        // SAFETY: PCID/PGE are rejected by hardware_live_root; the live root
        // is the current member's authenticated address owner.
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) live.root.address().raw(), options(nostack, preserves_flags))
        }
        binding
            .last_seen_generation
            .fetch_max(generation, Ordering::Release);
        request.served[slot].store(generation, Ordering::Release);
        request.ack[slot].store(generation, Ordering::Release);
        drained_mm = Some(live.mm.raw());
    }
    if let Some(mm) = drained_mm {
        record_shootdown_drained(slot, mm);
    }
    Ok(())
}

/// Settle outstanding shootdown debt before touching user memory in CPL0.
/// Any active debt for this root reloads CR3 and records acknowledgement.
pub fn sync_user_memory_generation() -> Result<(), ArchError> {
    service_shootdowns()
}

/// Completed x86 shootdown drain receipt. A producer passes this to the MM
/// publication layer to settle global drain debt with `acknowledge_global_drain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShootdownReceipt {
    pub context: AddressContext<RootGpa>,
    pub generation: u64,
}

impl ShootdownReceipt {
    pub const fn new(context: AddressContext<RootGpa>, generation: u64) -> Self {
        Self {
            context,
            generation,
        }
    }

    pub const fn mm_key(&self) -> NonZeroU64 {
        self.context.mm.raw()
    }

    pub const fn owner_generation(&self) -> NonZeroU64 {
        self.context.generation.raw()
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

#[cold]
#[inline(never)]
pub fn fatal_unacknowledged_shootdown(cpu: u32, root: u64, generation: u64) -> ! {
    #[cfg(target_os = "none")]
    unsafe {
        core::arch::asm!(
            "out dx, al",
            "2: hlt",
            "jmp 2b",
            in("dx") super::context::native::FATAL_PORT,
            in("rax") carrick_el1_abi::PANIC_SENTINEL,
            in("rsi") (u64::from(cpu) << 32) | (generation & 0xffff_ffff),
            in("rdi") root,
            options(noreturn)
        );
    }
    #[cfg(not(target_os = "none"))]
    panic!("fatal: shootdown ack never arrived for cpu {cpu}, root {root:#x}, gen {generation}");
}

#[cfg(target_os = "none")]
unsafe extern "Rust" {
    fn carrick_fixture_hold_check(
        table: &super::context::native::ShootdownTable,
        target_mode: u32,
    ) -> Result<(), ArchError>;
}

/// Publish the exact edited root/MM generation and wait only for matching
/// CPUs that were running when the request became visible. A stopped CPU
/// settles its retained generation through KICK before its next user access.
pub fn rendezvous_context(context: AddressContext<RootGpa>) -> Result<ShootdownReceipt, ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let slot = binding.cpu_slot as usize;
    let table = shootdown_table(binding)?;
    if current_address_owner(binding)? != context {
        return Err(ArchError::Unbound);
    }
    // Check if any peer currently has this root active (or changing).
    let mut any_peer_active = false;
    for peer in 0..table.requests.len() {
        if peer == slot {
            continue;
        }
        let member = &table.members[peer];
        if member.matches_or_changing(
            context.root.address().raw(),
            context.mm.raw().get(),
            context.generation.raw().get(),
        ) {
            any_peer_active = true;
            break;
        }
    }
    if !any_peer_active {
        // No other CPU has this root active: local INVLPG (executed during the
        // descriptor edit transaction) is sufficient.
        let seen_gen = binding.last_seen_generation.load(Ordering::Acquire);
        return Ok(ShootdownReceipt::new(context, seen_gen));
    }
    #[cfg(target_os = "none")]
    unsafe {
        carrick_fixture_hold_check(table, super::context::native::FIXTURE_HOLD_PUBLISH)?;
    }
    let generation = publish_root_request(context, table, slot)?;
    let request = table.requests.get(slot).ok_or(ArchError::Unbound)?;
    binding
        .last_seen_generation
        .fetch_max(generation, Ordering::Release);
    service_shootdowns()?;
    fence(Ordering::SeqCst);
    let mut awaited = [false; super::context::native::CPL0_MAX_CPUS];
    for (peer, awaited_peer) in awaited.iter_mut().enumerate().take(table.requests.len()) {
        if peer == slot {
            continue;
        }
        let member = &table.members[peer];
        if member.running.load(Ordering::Acquire) == 0
            || !member.matches_or_changing(
                context.root.address().raw(),
                context.mm.raw().get(),
                context.generation.raw().get(),
            )
        {
            continue;
        }
        *awaited_peer = true;
        let apic = bound_apic_id(CpuId::new(peer as u32))?;
        #[cfg(target_os = "none")]
        unsafe {
            carrick_fixture_hold_check(table, super::context::native::FIXTURE_HOLD_IPI)?;
        }
        // SAFETY: the retained request is published before this native IPI.
        unsafe { interrupts::hardware::send_shootdown(apic) }.map_err(|_| ArchError::Busy)?;
        icr_accepted(binding);
    }
    let tsc_hz = tsc_frequency().ok_or(ArchError::Unbound)?.get();
    let limit = tsc_hz.checked_mul(5).ok_or(ArchError::Unbound)?;
    let start = read_tsc();
    for (peer, &awaited_peer) in awaited.iter().enumerate().take(table.requests.len()) {
        if !awaited_peer {
            continue;
        }
        while request.ack[peer].load(Ordering::Acquire) < generation {
            let member = &table.members[peer];
            if member.running.load(Ordering::Acquire) == 0 {
                break;
            }
            service_shootdowns()?;
            if read_tsc().wrapping_sub(start) > limit {
                fatal_unacknowledged_shootdown(
                    peer as u32,
                    context.root.address().raw(),
                    generation,
                );
            }
            core::hint::spin_loop();
        }
    }
    Ok(ShootdownReceipt::new(context, generation))
}

/// Validate this CPU's invalidation generation before returning to user mode.
/// A CPU whose seen generation is behind does a full CR3 reload.
pub fn check_user_return_generation() -> Result<(), ArchError> {
    service_shootdowns()?;
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let table = shootdown_table(binding)?;
    let live = current_address_owner(binding)?;
    let mut latest_gen = binding.last_seen_generation.load(Ordering::Acquire);
    let mut behind = false;
    for request in &table.requests {
        let generation = request.generation.load(Ordering::Acquire);
        if generation > latest_gen
            && request.root.load(Ordering::Acquire) == live.root.address().raw()
            && request.mm_key.load(Ordering::Acquire) == live.mm.raw().get()
            && request.owner_generation.load(Ordering::Acquire) == live.generation.raw().get()
        {
            latest_gen = generation;
            behind = true;
        }
    }
    if behind {
        let root = live.root.address().raw();
        // SAFETY: PCID/PGE are rejected. Reloading CR3 drains stale translations before user mode.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) }
        binding
            .last_seen_generation
            .fetch_max(latest_gen, Ordering::Release);
    }
    Ok(())
}

/// Native two-sender fixture entry; normal MM edits pass the typed owner.
pub fn rendezvous_root(root: u64) -> Result<u64, ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let context = current_address_owner(binding)?;
    if context.root.address().raw() != root {
        return Err(ArchError::Unbound);
    }
    rendezvous_context(context).map(|receipt| receipt.generation)
}

pub fn read_tsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: RDTSC reads this admitted CPU's monotonic counter only.
    unsafe {
        core::arch::asm!(
            "rdtsc", out("eax") lo, out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

fn witness_mutual_rendezvous() -> Result<u64, ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let slot = binding.cpu_slot as usize;
    let table = shootdown_table(binding)?;
    if slot >= table.requests.len() {
        return Err(ArchError::Unbound);
    }
    let limit = tsc_frequency()
        .ok_or(ArchError::Unbound)?
        .get()
        .checked_mul(5)
        .ok_or(ArchError::Unbound)?;
    let start = read_tsc();
    table.fixture_arrived.fetch_or(1 << slot, Ordering::AcqRel);
    while table.fixture_arrived.load(Ordering::Acquire) != 0b11 {
        if read_tsc().wrapping_sub(start) > limit {
            return Err(ArchError::Busy);
        }
        core::hint::spin_loop();
    }
    let root = super::mmu::hardware_live_root()?.address().raw();
    let generation = rendezvous_root(root)?;
    let peer = 1 - slot;
    // Hold this fixture CPU live until it has serviced the peer's request.
    // Without this, a completed vCPU can leave KVM_RUN before the peer sends.
    loop {
        service_shootdowns()?;
        let peer_request = &table.requests[peer];
        let peer_generation = peer_request.generation.load(Ordering::Acquire);
        if peer_generation != 0 && peer_request.ack[slot].load(Ordering::Acquire) >= peer_generation
        {
            return Ok(generation);
        }
        if read_tsc().wrapping_sub(start) > limit {
            return Err(ArchError::Busy);
        }
        core::hint::spin_loop();
    }
}

/// Native interrupt identity. These are xAPIC vectors, never ARM GIC INTIDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeIrq {
    Timer,
    Kick,
    Resched,
    Shootdown,
}

impl NativeIrq {
    pub const fn from_vector(vector: u8) -> Option<Self> {
        match vector {
            interrupts::TIMER_VECTOR => Some(Self::Timer),
            interrupts::KICK_VECTOR => Some(Self::Kick),
            interrupts::RESCHED_VECTOR => Some(Self::Resched),
            interrupts::SHOOTDOWN_VECTOR => Some(Self::Shootdown),
            _ => None,
        }
    }

    pub const fn pending_bit(self) -> u32 {
        match self {
            Self::Timer => 1,
            Self::Kick => 2,
            Self::Resched => 4,
            Self::Shootdown => 8,
        }
    }
}

/// Retain the accepted native IRQ until the shared scheduler drains it.
/// The interrupt gate masks IF; the accepted xAPIC ISR must match its gate.
pub fn capture_irq(vector: u8) -> Result<NativeIrq, ArchError> {
    let irq = NativeIrq::from_vector(vector).ok_or(ArchError::InvalidFrame)?;
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    // SAFETY: this CPL0 CPU owns the mapped xAPIC ISR and IF is masked by
    // the interrupt gate throughout publication and EOI.
    if unsafe { interrupts::hardware::highest_in_service_vector() } != Some(vector) {
        return Err(ArchError::InvalidFrame);
    }
    if matches!(irq, NativeIrq::Shootdown | NativeIrq::Kick) {
        service_shootdowns()?;
    }
    if irq == NativeIrq::Kick {
        let table = shootdown_table(binding)?;
        table
            .kick_checks
            .get(binding.cpu_slot as usize)
            .ok_or(ArchError::Unbound)?
            .fetch_add(1, Ordering::Release);
    }
    binding
        .pending_irqs
        .fetch_or(irq.pending_bit(), Ordering::Release);
    // SAFETY: the matching vector was confirmed in service above; EOI does
    // not consume the pending mailbox bit or a shootdown generation receipt.
    unsafe { interrupts::hardware::end_interrupt() };
    Ok(irq)
}

fn bound_apic_id(slot: CpuId) -> Result<interrupts::ApicId, ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    if binding.wake_routes_address == 0 {
        return Err(ArchError::Unbound);
    }
    // SAFETY: stopped-host bootstrap mapped and initialized this exact table
    // before any vCPU ran; it remains live until every vCPU retires.
    let routes = unsafe {
        &*(binding.wake_routes_address as *const super::context::native::PublishedApicIds)
    };
    routes
        .destination(slot)
        .map(|route| interrupts::ApicId(route.0))
        .ok_or(ArchError::Unbound)
}

/// What became of a reschedule IPI [`send_resched`] was asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReschedSend {
    /// The local APIC accepted the command.
    Sent,
    /// The local APIC was still sending this CPU's previous IPI (ICR
    /// delivery status busy). That is "not now": the IPI is owed in this
    /// CPU's binding ([`CpuBinding::owed_resched`]) and sent again at its
    /// next delivery point ([`deliver_owed_resched`]), at the latest before
    /// it returns to user ([`deliver_owed_resched_before_user`]). Nothing
    /// for the caller to do.
    ///
    /// [`CpuBinding::owed_resched`]: super::context::native::CpuBinding::owed_resched
    Owed,
}

/// Send a scheduler reschedule using a slot-indexed published APIC route.
///
/// A busy ICR never fails the send and is never spun on (#3083): the IPI
/// is owed by this CPU and resent once at each of its delivery points.
/// Only a broken invariant (no binding, no published route) is an error.
pub fn send_resched(slot: carrick_sched_core::SlotId) -> Result<ReschedSend, ArchError> {
    let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
    let apic = bound_apic_id(CpuId::new(u32::from(slot.raw())))?;
    // Older owed IPIs go first: this CPU's next send is a delivery point.
    let _ = deliver_owed_resched(DeliveryPoint::Send);
    if bounded_resched_send(binding, apic, DeliveryPoint::Send) {
        Ok(ReschedSend::Sent)
    } else {
        owe_resched(binding, slot);
        Ok(ReschedSend::Owed)
    }
}

/// Owed reschedule IPIs this CPU resent, for the KVM witness's census.
#[cfg(feature = "test-support")]
static OWED_RESCHED_RESENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Sends that found the ICR busy by injection, for the census.
#[cfg(feature = "test-support")]
static RESCHED_BUSY_INJECTED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Busy-to-idle transitions an idle-ICR wait observed, for the census.
#[cfg(feature = "test-support")]
static RESCHED_ICR_WAITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The last idle-ICR poll read busy (by injection).
#[cfg(feature = "test-support")]
static RESCHED_POLL_SAW_BUSY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Where the armed CPU stalls past the last-chance bound once, as a host
/// that deschedules the vCPU there would ([`ReschedStall::encode`]; 0:
/// nowhere).
#[cfg(feature = "test-support")]
static RESCHED_STALL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Where an injected host deschedule stalls the armed CPU past the
/// last-chance wait's bound, once (#3083 witness).
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReschedStall {
    /// Before the last-chance wait's first idle-ICR poll.
    BeforePoll,
    /// Right after an idle-ICR poll read the ICR busy.
    AfterBusyPoll,
    /// Right after the `n`th send that found the ICR busy (counting from
    /// the arming, first sends and resends alike).
    AfterBusySend(u32),
    /// Right before the `n`th send of the armed CPU, whatever it finds
    /// (counting from the arming, first sends and resends alike).
    BeforeSend(u32),
}

#[cfg(feature = "test-support")]
impl ReschedStall {
    fn encode(self) -> u64 {
        match self {
            Self::BeforePoll => 1,
            Self::AfterBusyPoll => 2,
            Self::AfterBusySend(n) => 3 | u64::from(n) << 8,
            Self::BeforeSend(n) => 4 | u64::from(n) << 8,
        }
    }
}
/// Sends of the armed CPU since boot, for [`ReschedStall::BeforeSend`].
#[cfg(feature = "test-support")]
static RESCHED_SENDS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// The armed CPU's next sends, one bit each from the lowest (1: the send
/// finds the ICR busy), above a marker bit; 0 or 1: none left. Used in
/// place of the busy count while nonzero.
#[cfg(feature = "test-support")]
static RESCHED_SEND_PATTERN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The armed CPU's first injected busy send also owes its own slot, as
/// a self-kick ([`carrick_sched_core::WakeMechanics::arm_slice_timer`])
/// that found the ICR busy would: two destinations owed at once.
#[cfg(feature = "test-support")]
static RESCHED_OWE_SELF: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// The two-destination witness (#3129 P0 1): the armed CPU's next send
/// finds the ICR busy and owes its own slot besides the target's, so the
/// next resend pass sends two. The pass's first send is accepted after a
/// stall past the bound, and its second finds the ICR busy (with that
/// fresh IPI); one poll then reads busy, the next idle. A send judged by a
/// clock read before the pass charges the fresh IPI for the stall. False
/// when an injection is still armed.
#[cfg(feature = "test-support")]
pub fn inject_resched_two_owed_stalled() -> bool {
    let first = RESCHED_SENDS.load(Ordering::Acquire);
    // busy (the first send), accepted (after the stall), busy; marker.
    if !inject_resched_busy(0, 1, Some(ReschedStall::BeforeSend(first + 2))) {
        return false;
    }
    RESCHED_OWE_SELF.store(true, Ordering::Release);
    RESCHED_SEND_PATTERN.store(0b1101, Ordering::Release);
    true
}

/// Take the armed CPU's next send result from the pattern: `Some(busy)`
/// while one is left.
#[cfg(feature = "test-support")]
fn patterned_busy() -> Option<bool> {
    if !injection_armed_here() {
        return None;
    }
    let mut busy = None;
    let _ = RESCHED_SEND_PATTERN.fetch_update(Ordering::AcqRel, Ordering::Acquire, |p| {
        if p <= 1 {
            busy = None;
            return None;
        }
        busy = Some(p & 1 == 1);
        Some(if p >> 1 == 1 { 0 } else { p >> 1 })
    });
    busy
}
/// The armed CPU's bound clock ([`bound_now`]) for the #3083 witnesses.
#[cfg(feature = "test-support")]
static RESCHED_WITNESS_CLOCK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The bound in witness-clock ticks: one tick per ICR operation.
#[cfg(feature = "test-support")]
const WITNESS_BOUND_TICKS: u128 = 64;
/// Injected stalls that ran, for the census.
#[cfg(feature = "test-support")]
static RESCHED_STALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The [`UserReturn`] of the last resend at a return to user, for the census.
#[cfg(feature = "test-support")]
static RESCHED_RESEND_SITE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// The CPU slot (plus one) the busy injection applies to.
#[cfg(feature = "test-support")]
static RESCHED_BUSY_CPU: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// How many more of that CPU's IPI sends find the ICR busy (`u32::MAX`:
/// every one).
#[cfg(feature = "test-support")]
static RESCHED_SEND_BUSY_LEFT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
/// How many more of that CPU's idle-ICR polls read the ICR busy.
#[cfg(feature = "test-support")]
static RESCHED_POLL_BUSY_LEFT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Make this CPU's next `sends` reschedule IPI sends (first sends and
/// resends alike; `u32::MAX`: all of them, until an idle-ICR wait sees the
/// ICR go from busy to idle) and its next `polls` idle-ICR polls find the
/// ICR busy (#3083 witness), and, with `stall`, make this CPU stall past
/// the last-chance bound once at that point. Another CPU's sends, polls
/// and waits never consume them. False when some are still armed, or this
/// CPU has no binding.
#[cfg(feature = "test-support")]
pub fn inject_resched_busy(sends: u32, polls: u32, stall: Option<ReschedStall>) -> bool {
    let Some(binding) = super::context::current_cpu_binding() else {
        return false;
    };
    if RESCHED_SEND_BUSY_LEFT.load(Ordering::Acquire) != 0
        || RESCHED_POLL_BUSY_LEFT.load(Ordering::Acquire) != 0
        || RESCHED_STALL.load(Ordering::Acquire) != 0
    {
        return false;
    }
    if RESCHED_SEND_PATTERN.load(Ordering::Acquire) > 1 {
        return false;
    }
    let stall = stall.map_or(0, |stall| match stall {
        // The nth busy send from now, as an absolute census count.
        ReschedStall::AfterBusySend(n) => ReschedStall::AfterBusySend(
            n.saturating_add(RESCHED_BUSY_INJECTED.load(Ordering::Acquire) as u32),
        )
        .encode(),
        stall => stall.encode(),
    });
    binding.icr_failing_since.store(0, Ordering::Release);
    RESCHED_BUSY_CPU.store(binding.cpu_slot + 1, Ordering::Release);
    RESCHED_STALL.store(stall, Ordering::Release);
    RESCHED_POLL_BUSY_LEFT.store(polls, Ordering::Release);
    RESCHED_SEND_BUSY_LEFT.store(sends, Ordering::Release);
    true
}

/// Whether this CPU is the one the busy injection was armed on.
#[cfg(feature = "test-support")]
fn injection_armed_here() -> bool {
    super::context::current_cpu_binding()
        .is_some_and(|binding| RESCHED_BUSY_CPU.load(Ordering::Acquire) == binding.cpu_slot + 1)
}

/// `(sends found busy by injection, owed IPIs resent, busy-to-idle
/// transitions an idle-ICR wait observed, the last resend's UserReturn as
/// u8)`, for the #3083 witness.
#[cfg(feature = "test-support")]
pub fn resched_busy_census() -> (u64, u64, u64, u8, u64) {
    (
        RESCHED_BUSY_INJECTED.load(Ordering::Acquire),
        OWED_RESCHED_RESENT.load(Ordering::Acquire),
        RESCHED_ICR_WAITS.load(Ordering::Acquire),
        RESCHED_RESEND_SITE.load(Ordering::Acquire),
        RESCHED_STALLS.load(Ordering::Acquire),
    )
}

/// Take one injected busy result from `left` for this CPU.
#[cfg(feature = "test-support")]
fn injected_busy(left: &core::sync::atomic::AtomicU32) -> bool {
    injection_armed_here()
        && left
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| match n {
                0 => None,
                u32::MAX => Some(u32::MAX),
                n => Some(n - 1),
            })
            .is_ok()
}

fn send_resched_ipi(apic: interrupts::ApicId) -> Result<(), interrupts::IpiBusy> {
    #[cfg(feature = "test-support")]
    if injection_armed_here() {
        let sends = RESCHED_SENDS.fetch_add(1, Ordering::AcqRel) + 1;
        injected_stall(ReschedStall::BeforeSend(sends));
    }
    #[cfg(feature = "test-support")]
    if patterned_busy().unwrap_or_else(|| injected_busy(&RESCHED_SEND_BUSY_LEFT)) {
        if RESCHED_OWE_SELF.swap(false, Ordering::AcqRel)
            && let Some(binding) = super::context::current_cpu_binding()
            && let Ok(own) = u8::try_from(binding.cpu_slot)
        {
            owe_resched(binding, carrick_sched_core::SlotId::new(own));
        }
        let count = RESCHED_BUSY_INJECTED.fetch_add(1, Ordering::AcqRel) + 1;
        injected_stall(ReschedStall::AfterBusySend(count as u32));
        return Err(interrupts::IpiBusy);
    }
    // SAFETY: the scheduler published the target work before sending this
    // IPI; the stopped bootstrap retains the destination APIC until
    // retirement.
    unsafe { interrupts::hardware::send_resched(apic) }
}

/// Whether this CPU's own ICR still reads busy, for the idle-ICR wait.
fn icr_poll_busy() -> bool {
    #[cfg(feature = "test-support")]
    if injected_busy(&RESCHED_POLL_BUSY_LEFT) {
        RESCHED_POLL_SAW_BUSY.store(true, Ordering::Release);
        injected_stall(ReschedStall::AfterBusyPoll);
        return true;
    }
    // SAFETY: CPL0 on this CPU, with its local APIC mapped.
    let busy = unsafe { interrupts::hardware::icr_busy() };
    // An injected busy ICR that now reads idle on the armed CPU: the
    // transient is over, and the sends it held busy go out.
    #[cfg(feature = "test-support")]
    if !busy && injection_armed_here() && RESCHED_POLL_SAW_BUSY.swap(false, Ordering::AcqRel) {
        RESCHED_ICR_WAITS.fetch_add(1, Ordering::AcqRel);
        RESCHED_SEND_BUSY_LEFT.store(0, Ordering::Release);
        RESCHED_SEND_PATTERN.store(0, Ordering::Release);
    }
    busy
}

/// The injected host deschedule: stall the armed CPU, once, at `here`, for
/// twice the bound, on the witness clock ([`bound_now`]).
#[cfg(feature = "test-support")]
fn injected_stall(here: ReschedStall) {
    if !injection_armed_here()
        || RESCHED_STALL
            .compare_exchange(here.encode(), 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    // The host holds the vCPU for twice the bound: on the witness clock.
    RESCHED_WITNESS_CLOCK.fetch_add(2 * WITNESS_BOUND_TICKS as u64, Ordering::AcqRel);
    RESCHED_STALLS.fetch_add(1, Ordering::AcqRel);
}

fn owe_resched(binding: &super::context::native::CpuBinding, slot: carrick_sched_core::SlotId) {
    let index = usize::from(slot.raw());
    let Some(word) = binding.owed_resched.get(index / 64) else {
        // A slot the published routes named is a zone slot: always in range.
        super::fatal_entry_binding();
    };
    word.fetch_or(1 << (index % 64), Ordering::AcqRel);
}

/// A delivery point of the reschedule IPIs this CPU owes (#3083), named
/// in its [`ApicFault`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryPoint {
    /// This CPU's next reschedule send ([`send_resched`]).
    Send,
    /// An idle pass, before its reads or before HLT.
    Idle,
    /// An interrupt that returns to the kernel.
    KernelInterrupt,
    /// A return to user, the last-chance point
    /// ([`deliver_owed_resched_before_user`]).
    User(UserReturn),
}

/// Resend, once each, the reschedule IPIs this CPU owes ([`ReschedSend::Owed`]).
/// Called at every delivery point of this CPU short of a return to user:
/// its next reschedule send, each idle pass (before its reads, and before
/// HLT) and every interrupt that returns to the kernel. True when none is
/// owed any more; an IPI that finds the ICR busy again stays owed for the
/// next point, never waited on, unless the ICR has stayed busy past this
/// CPU's bound ([`icr_failed`]). A return to user is the last-chance point
/// ([`deliver_owed_resched_before_user`]).
#[must_use]
pub fn deliver_owed_resched(at: DeliveryPoint) -> bool {
    resend_owed(at).clear
}

/// What one resend pass over this CPU's owed IPIs did.
struct Resent {
    /// None is owed any more.
    clear: bool,
    /// At least one owed IPI was sent.
    #[cfg_attr(
        not(feature = "test-support"),
        expect(dead_code, reason = "only the #3083 witness census reads it")
    )]
    progress: bool,
}

fn resend_owed(at: DeliveryPoint) -> Resent {
    let Some(binding) = super::context::current_cpu_binding() else {
        return Resent {
            clear: true,
            progress: false,
        };
    };
    let mut clear = true;
    let mut progress = false;
    for (word_index, word) in binding.owed_resched.iter().enumerate() {
        let mut owed = word.swap(0, Ordering::AcqRel);
        while owed != 0 {
            let bit = owed.trailing_zeros() as usize;
            let Some(slot) = u8::try_from(word_index * 64 + bit)
                .ok()
                .map(carrick_sched_core::SlotId::new)
            else {
                super::fatal_entry_binding();
            };
            let Ok(apic) = bound_apic_id(CpuId::new(u32::from(slot.raw()))) else {
                // The route was published when the IPI was owed, and routes
                // live until every vCPU retires.
                super::fatal_entry_binding();
            };
            if !bounded_resched_send(binding, apic, at) {
                // Still busy: keep this and the rest owed, in order.
                word.fetch_or(owed, Ordering::AcqRel);
                clear = false;
                break;
            }
            #[cfg(feature = "test-support")]
            OWED_RESCHED_RESENT.fetch_add(1, Ordering::AcqRel);
            progress = true;
            owed &= owed - 1;
        }
        if !clear {
            break;
        }
    }
    Resent { clear, progress }
}

/// One reschedule IPI send under this CPU's ICR bound: true when the APIC
/// accepted it. The bound's clock is read before the send starts.
fn bounded_resched_send(
    binding: &super::context::native::CpuBinding,
    apic: interrupts::ApicId,
    at: DeliveryPoint,
) -> bool {
    let started = bound_now();
    core::sync::atomic::fence(Ordering::SeqCst);
    let sent = send_resched_ipi(apic).is_ok();
    if sent {
        icr_accepted(binding);
    } else {
        icr_failed(binding, started, at);
    }
    sent
}

/// How long this CPU's own ICR may stay busy before its local APIC counts
/// as broken. The delivery-status bit is a hardware handshake that clears
/// once the APIC has handed the previous IPI to the interconnect, a few
/// bus cycles; the SDM gives no number. One millisecond is orders of
/// magnitude past it, so reaching it with no IPI sent is a broken
/// invariant ([`ApicFault::IcrNeverAccepted`]), never contention.
const ICR_IDLE_BOUND_NS: u128 = 1_000_000;

/// The APIC accepted an ICR command of this CPU (any IPI): its ICR is
/// making progress, and the bound restarts at the next failure.
fn icr_accepted(binding: &super::context::native::CpuBinding) {
    binding.icr_failing_since.store(0, Ordering::Release);
}

/// An ICR operation of this CPU that started at `started` (a send, or an
/// idle-ICR poll) found the ICR busy (#3083). The bound belongs to the CPU,
/// not to one delivery point: it runs from the start of the first failed
/// operation since the APIC last accepted a command of this CPU
/// ([`CpuBinding::icr_failing_since`]), across delivery points (idle passes
/// included), and only a failure whose operation itself started past it
/// ends the run. A failure whose operation started inside the bound is
/// never fatal, however long the host then held the vCPU: its result is
/// stale, and the next operation is judged on its own start.
///
/// [`CpuBinding::icr_failing_since`]: super::context::native::CpuBinding::icr_failing_since
fn icr_failed(binding: &super::context::native::CpuBinding, started: u64, at: DeliveryPoint) {
    // Zero is "none": a start of zero counts from one.
    let started = started.max(1);
    let since = match binding.icr_failing_since.compare_exchange(
        0,
        started,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => started,
        Err(since) => since,
    };
    if u128::from(started.saturating_sub(since)) > bound_ticks() {
        icr_never_accepted(at);
    }
}

/// The last-chance delivery point (#3083): this CPU returns to user, and
/// may then run with no later kernel entry (a syscall-free loop, no timer
/// armed). Resend what it owes as [`deliver_owed_resched`] does; an IPI
/// whose ICR is still busy is not left owed past this point, but waits
/// for this CPU's own ICR to go idle (an ISA mechanic, how an x86 kernel
/// sends an IPI: no software holder to enrol on, and a timer retry would
/// be polling) and is then sent. Every send and poll is judged by this
/// CPU's bound ([`icr_failed`]): an ICR that keeps failing past it is a
/// broken local APIC, fatal.
pub fn deliver_owed_resched_before_user(site: UserReturn) {
    let at = DeliveryPoint::User(site);
    loop {
        let resent = resend_owed(at);
        #[cfg(feature = "test-support")]
        if resent.progress {
            RESCHED_RESEND_SITE.store(site as u8, Ordering::Release);
        }
        if resent.clear {
            return;
        }
        wait_icr_idle(at);
    }
}

/// The local APIC broke the ICR handshake at the delivery point `at`.
fn icr_never_accepted(at: DeliveryPoint) -> ! {
    super::transport::fatal_boot_named(
        file!(),
        line!(),
        column!(),
        &ApicFault::IcrNeverAccepted { at },
    )
}

/// A local APIC that broke the ICR handshake: a broken invariant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApicFault {
    /// The ICR stayed busy, or kept refusing the send, past
    /// [`ICR_IDLE_BOUND_NS`] with no IPI accepted, at this delivery point.
    IcrNeverAccepted { at: DeliveryPoint },
}

impl core::fmt::Display for ApicFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IcrNeverAccepted {
                at: DeliveryPoint::User(at),
            } => write!(f, "ApicFault::IcrNeverAccepted at {at:?}"),
            Self::IcrNeverAccepted { at } => write!(f, "ApicFault::IcrNeverAccepted at {at:?}"),
        }
    }
}

/// The return to user a last-chance delivery runs at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UserReturn {
    /// A syscall's return (`carrier_validate_return`).
    Syscall = 1,
    /// The scheduler resuming a parked thread (`resume_parked`).
    Resume = 2,
    /// A resolved user page fault.
    PageFault = 3,
    /// An interrupt taken in user mode.
    Interrupt = 4,
}

/// Wait for this CPU's own ICR to read idle, each busy poll judged by this
/// CPU's bound ([`icr_failed`]) on its own start.
fn wait_icr_idle(at: DeliveryPoint) {
    let Some(binding) = super::context::current_cpu_binding() else {
        return;
    };
    #[cfg(feature = "test-support")]
    injected_stall(ReschedStall::BeforePoll);
    loop {
        let started = bound_now();
        if !icr_poll_busy() {
            return;
        }
        icr_failed(binding, started, at);
        core::hint::spin_loop();
    }
}

/// The bound's clock: the TSC, read ordered before the ICR operation that
/// follows it ([`read_tsc_ordered`]). Under an armed #3083 injection, the
/// witness's clock instead: it advances one tick per read and by twice the
/// bound at an injected stall, so a loaded host's scheduling never moves a
/// witness's verdict.
fn bound_now() -> u64 {
    #[cfg(feature = "test-support")]
    if injection_armed_here() {
        return RESCHED_WITNESS_CLOCK.fetch_add(1, Ordering::AcqRel) + 1;
    }
    read_tsc_ordered()
}

/// [`ICR_IDLE_BOUND_NS`] in the bound's clock's ticks.
fn bound_ticks() -> u128 {
    #[cfg(feature = "test-support")]
    if injection_armed_here() {
        return WITNESS_BOUND_TICKS;
    }
    let Some(hz) = tsc_frequency() else {
        super::fatal_entry_binding();
    };
    u128::from(hz.get()) * ICR_IDLE_BOUND_NS / 1_000_000_000
}

/// RDTSC ordered with the ICR operation after it: the LFENCE before waits
/// for every earlier instruction to complete locally, and the one after
/// keeps later instructions, the ICR access among them, from starting
/// before the read (Intel SDM Vol. 2B, RDTSC). Not `nomem`: the compiler
/// keeps memory accesses on their side too.
fn read_tsc_ordered() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: LFENCE and RDTSC read this admitted CPU's monotonic counter
    // only.
    unsafe {
        core::arch::asm!(
            "lfence", "rdtsc", "lfence", out("eax") lo, out("edx") hi,
            options(nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Query the TSC frequency from architectural CPUID or the exact KVM binding.
pub fn tsc_frequency() -> Option<NonZeroU64> {
    if let Some(hz) = super::context::current_cpu_binding()
        .and_then(|binding| NonZeroU64::new(binding.tsc_hz.load(Ordering::Acquire)))
    {
        return Some(hz);
    }
    let max_leaf: u32;
    // SAFETY: CPUID leaf 0 returns max basic leaf without side effects.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0u32 => max_leaf,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    if max_leaf >= 0x15 {
        let eax: u32;
        let ebx: u32;
        let ecx: u32;
        // SAFETY: CPUID leaf 0x15 returns TSC frequency ratio and crystal clock.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "mov {0:e}, ebx",
                "pop rbx",
                out(reg) ebx,
                inout("eax") 0x15u32 => eax,
                out("ecx") ecx,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        if eax != 0
            && ebx != 0
            && ecx != 0
            && let Some(prod) = (ecx as u64).checked_mul(ebx as u64)
            && let Some(hz) = NonZeroU64::new(prod / (eax as u64))
        {
            return Some(hz);
        }
    }
    if max_leaf >= 0x16 {
        let eax: u32;
        // SAFETY: CPUID leaf 0x16 returns processor base frequency in MHz.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0x16u32 => eax,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        if eax != 0
            && let Some(hz) = (eax as u64)
                .checked_mul(1_000_000)
                .and_then(NonZeroU64::new)
        {
            return Some(hz);
        }
    }
    None
}

fn has_tsc_deadline() -> bool {
    let features: u32;
    // SAFETY: CPUID leaf 1 reports this vCPU's TSC-deadline MSR capability.
    unsafe {
        core::arch::asm!(
            "push rbx", "cpuid", "pop rbx",
            inout("eax") 1_u32 => _,
            out("ecx") features,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    features & (1 << 24) != 0
}

impl InterruptBackend for X86Backend {
    fn counter(&mut self) -> Result<CounterTick, Self::Error> {
        let (lo, hi): (u32, u32);
        // SAFETY: RDTSC reads the native monotonic counter without touching
        // guest memory or interrupt state.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(CounterTick::new((u64::from(hi) << 32) | u64::from(lo)))
    }
    fn frequency(&mut self) -> Result<CounterFrequency, Self::Error> {
        tsc_frequency()
            .map(CounterFrequency::new)
            .ok_or(ArchError::Unbound)
    }
    fn arm_timer(&mut self, deadline: Option<Deadline>) -> Result<(), Self::Error> {
        let binding = super::context::current_cpu_binding().ok_or(ArchError::Unbound)?;
        // The binding belongs to this vCPU incarnation, so both the APIC
        // enable and the CPUID capability read are needed only on its first
        // arm. In particular SVM intercepts CPUID and emulates both APIC
        // enable writes; repeating those on every scheduler boundary makes
        // a timer-intensive guest pay three needless VM exits per arm.
        const TSC_DEADLINE: u64 = 1;
        const APIC_UNCALIBRATED: u64 = 2;
        let mut apic_state = binding.apic_timer_hz.load();
        if apic_state == 0 {
            let tsc_deadline = has_tsc_deadline();
            // SAFETY: this exact CPL0 CPU has its xAPIC mapped by bootstrap.
            // The caller has interrupts masked; publish the state only after
            // the APIC writes complete, so an interrupt cannot see a false
            // initialized state.
            unsafe { interrupts::hardware::enable() };
            apic_state = if tsc_deadline {
                // SAFETY: CPUID qualified IA32_TSC_DEADLINE and interrupts are
                // masked while programming `LVT_TIMER` once for this vCPU
                // incarnation (#3911).
                unsafe { interrupts::hardware::enable_tsc_deadline() };
                if let Some(armed) =
                    usize::try_from(binding.cpu_slot)
                        .ok()
                        .and_then(|slot| TSC_DEADLINE_ARMED.get(slot))
                {
                    armed.store(false, Ordering::Relaxed);
                }
                TSC_DEADLINE
            } else {
                APIC_UNCALIBRATED
            };
            // SAFETY: this vCPU's CPUID was read and its APIC was enabled
            // before the qualified mode is published to the binding.
            unsafe { binding.apic_timer_hz.publish(apic_state) };
        }
        if apic_state == TSC_DEADLINE {
            let value = deadline.map(|d| d.0.raw()).filter(|v| *v != 0);
            let armed = usize::try_from(binding.cpu_slot)
                .ok()
                .and_then(|slot| TSC_DEADLINE_ARMED.get(slot));
            if value.is_none() && armed.is_some_and(|cell| !cell.load(Ordering::Relaxed)) {
                return Ok(());
            }
            // SAFETY: CPUID qualified IA32_TSC_DEADLINE; the argument uses
            // the same absolute TSC domain as `counter()`.
            unsafe { interrupts::hardware::arm_tsc_deadline(value) };
            if let Some(cell) = armed {
                cell.store(value.is_some(), Ordering::Relaxed);
            }
            if value.is_some() {
                // SAFETY: this vCPU owns `binding` and just wrote a non-zero
                // deadline to `IA32_TSC_DEADLINE`.
                unsafe { binding.tsc_deadline_arms.record_arm() };
            }
        } else {
            let tsc_hz = self.frequency()?.raw().get();
            let mut apic_hz = apic_state;
            if deadline.is_some() && apic_hz == APIC_UNCALIBRATED {
                // SAFETY: this CPU owns its mapped xAPIC timer while stopped
                // in CPL0. The measured rate is retained for later arms.
                apic_hz = unsafe { interrupts::hardware::measure_timer_rate(tsc_hz) }
                    .filter(|rate| *rate > APIC_UNCALIBRATED)
                    .ok_or(ArchError::Unbound)?;
                // SAFETY: the rate was measured on this exact vCPU and is
                // larger than the reserved initialization states.
                unsafe { binding.apic_timer_hz.publish(apic_hz) };
            }
            let ticks = deadline
                .map(|d| {
                    let delta = d.0.raw().saturating_sub(self.counter()?.raw()).max(1);
                    interrupts::calibrated_timer_ticks(delta, apic_hz, tsc_hz)
                        .ok_or(ArchError::Unbound)
                })
                .transpose()?;
            // SAFETY: the APIC rate was measured on this CPU; the one-shot
            // count and divider are in the same calibrated tick domain.
            unsafe { interrupts::hardware::arm_timer(ticks) };
        }
        Ok(())
    }
    fn send_wake(&mut self, target: CpuTarget, _token: WakeToken) -> Result<(), Self::Error> {
        let apic_id = bound_apic_id(target.cpu)?;
        core::sync::atomic::fence(Ordering::SeqCst);
        // SAFETY: caller published wake ownership first; target CPU is bound.
        unsafe { interrupts::hardware::send_wake(apic_id) }.map_err(|_| ArchError::Busy)?;
        if let Some(binding) = super::context::current_cpu_binding() {
            icr_accepted(binding);
        }
        Ok(())
    }
    fn ack_interrupt(
        &mut self,
    ) -> Result<Option<InterruptAck<Self::HardwareInterrupt>>, Self::Error> {
        // SAFETY: CPL0 reads the local APIC in-service register to determine the active vector.
        let vector = unsafe { interrupts::hardware::highest_in_service_vector() };
        let Some(vector) = vector else {
            return Ok(None);
        };
        if vector == interrupts::SPURIOUS_VECTOR {
            return Ok(None);
        }
        let reason = if vector == interrupts::TIMER_VECTOR {
            InterruptReason::Timer
        } else {
            InterruptReason::External
        };
        Ok(Some(InterruptAck {
            reason,
            hardware: u32::from(vector),
        }))
    }
    fn end_interrupt(
        &mut self,
        _ack: InterruptAck<Self::HardwareInterrupt>,
    ) -> Result<(), Self::Error> {
        // SAFETY: the acknowledged interrupt belongs to this CPL0 CPU.
        unsafe { interrupts::hardware::end_interrupt() };
        Ok(())
    }
    fn mask_interrupts(&mut self) -> Self::InterruptMask {
        // SAFETY: CPL0 owns IF and restores this saved mask on the same lane.
        unsafe { interrupts::hardware::mask_interrupts() }
    }
    fn restore_interrupts(&mut self, mask: Self::InterruptMask) -> Result<(), Self::Error> {
        // SAFETY: the caller has dropped all locks before restoring IF.
        unsafe { interrupts::hardware::restore_interrupts(mask) };
        Ok(())
    }
    fn park_until_interrupt(&mut self) -> Result<(), Self::Error> {
        // SAFETY: the owner has checked its queue with IF masked; STI+HLT
        // closes the lost-wake window and returns with IF masked.
        unsafe { interrupts::hardware::park_until_interrupt() };
        Ok(())
    }
    fn current_cpu(&mut self) -> CpuId {
        let Some(binding) = super::context::current_cpu_binding() else {
            super::transport::fatal_entry_binding();
        };
        CpuId::new(binding.cpu_slot)
    }
}

/// A CPL0-only fixture syscall that exercises this shared kernel interrupt module.
pub const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;

pub fn witness(op: u64, arg: u64) -> u64 {
    let mut backend = X86Backend;
    match op {
        0 => match backend.frequency() {
            Ok(freq) => freq.raw().get(),
            Err(_) => 0,
        },
        1 => {
            let deadline = if arg != 0 {
                Some(Deadline(CounterTick::new(arg)))
            } else {
                None
            };
            match backend.arm_timer(deadline) {
                Ok(()) => 0,
                Err(_) => u64::MAX,
            }
        }
        2 => {
            let target = CpuTarget {
                cpu: CpuId::new(arg as u32),
                generation: carrick_guest_arch::CpuGeneration::new(core::num::NonZeroU64::MIN),
            };
            let token = WakeToken {
                task: carrick_guest_arch::TaskIdentity {
                    carrier: carrick_guest_arch::CarrierGeneration::new(core::num::NonZeroU64::MIN),
                    task: carrick_guest_arch::TaskSerial::new(core::num::NonZeroU64::MIN),
                    execution: carrick_guest_arch::ExecutionGeneration::new(
                        core::num::NonZeroU64::MIN,
                    ),
                },
                operation: carrick_guest_arch::OperationSequence::new(core::num::NonZeroU64::MIN),
            };
            match backend.send_wake(target, token) {
                Ok(()) => 0,
                Err(_) => u64::MAX,
            }
        }
        3 => match backend.ack_interrupt() {
            Ok(Some(ack)) => u64::from(ack.hardware),
            Ok(None) => 0,
            Err(_) => u64::MAX,
        },
        4 => {
            // Exercise the scheduler's current reschedule path, including
            // its stored route and interrupt identity, on two real vCPUs.
            use crate::substrate::sched::ThreadCpu;
            let Ok(slot) = u8::try_from(arg) else {
                return u64::MAX;
            };
            let route = arg + 1;
            crate::substrate::sched::hw::HardwareCpu
                .send_resched(carrick_sched_core::SlotId::new(slot), route);
            0
        }
        5 => {
            use crate::substrate::sched::ThreadCpu;
            u64::from(crate::substrate::sched::hw::HardwareCpu.ack_irq())
        }
        6 => witness_mutual_rendezvous().unwrap_or(u64::MAX),
        _ => u64::MAX,
    }
}
