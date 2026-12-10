//! EL1's hardware side of the in-guest switch: the fixup-guarded user-word
//! load, the system-register moves and the audited FP/SIMD save/load
//! routines in `aarch64_context`. These are EL1 guest instructions, not
//! host operations; the EL1 image checker audits the FP/SIMD leaf.

#[cfg(target_os = "none")]
use super::ThreadCpu;
use super::UserWord;
#[cfg(any(
    test,
    feature = "host-test",
    all(target_os = "none", target_arch = "aarch64")
))]
mod aarch64_context;
#[cfg(any(test, feature = "host-test"))]
pub(super) use aarch64_context::{load_frame, load_position, save_frame, save_position};
use carrick_el1_abi::CurrentTask;
#[cfg(target_os = "none")]
use carrick_el1_abi::{Aarch64ParkedContext, TrapFrame};

/// EL1's user-word reader: stage-1 permission check, then one fixup-guarded
/// unprivileged 32-bit load (single-copy atomic for an aligned word).
pub struct HardwareUserWord;

impl UserWord for HardwareUserWord {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn read_u32(&self, task: &CurrentTask, uaddr: u64) -> Option<u32> {
        use crate::substrate::file::MemoryValidator;
        if crate::substrate::file::HardwareValidator.readable_bytes(uaddr, 4) < 4 {
            return None;
        }
        let fixup_ptr = &task.linux.fixup_pc as *const _ as *const u64;
        let mut ok: u64 = 1;
        let value: u64;
        // SAFETY: a fault on the user word is intercepted by the EL1 fixup,
        // which resumes at label 2.
        unsafe {
            core::arch::asm!(
                "adr {tmp}, 2f",
                "str {tmp}, [{fixup}]",
                "ldtr {val:w}, [{addr}]",
                "str xzr, [{fixup}]",
                "b 3f",
                "2:",
                "str xzr, [{fixup}]",
                "mov {ok}, #0",
                "mov {val}, #0",
                "3:",
                tmp = out(reg) _,
                fixup = in(reg) fixup_ptr,
                addr = in(reg) uaddr,
                val = out(reg) value,
                ok = inout(reg) ok,
                options(nostack)
            );
        }
        (ok != 0).then_some(value as u32)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn read_u32(&self, task: &CurrentTask, uaddr: u64) -> Option<u32> {
        crate::isa::x86::user_access::read_u32(task, uaddr)
    }

    #[cfg(not(target_os = "none"))]
    fn read_u32(&self, _task: &CurrentTask, uaddr: u64) -> Option<u32> {
        // Host builds (unit tests): the "user" word is host memory.
        // SAFETY: tests pass the address of a live, aligned u32.
        Some(
            unsafe { core::sync::atomic::AtomicU32::from_ptr(uaddr as *mut u32) }
                .load(core::sync::atomic::Ordering::Acquire),
        )
    }

    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn read_u64(&self, task: &CurrentTask, uaddr: u64) -> Option<u64> {
        use crate::substrate::file::MemoryValidator;
        if crate::substrate::file::HardwareValidator.readable_bytes(uaddr, 8) < 8 {
            return None;
        }
        let fixup_ptr = &task.linux.fixup_pc as *const _ as *const u64;
        let mut ok: u64 = 1;
        let value: u64;
        // SAFETY: a fault on the user word is intercepted by the EL1 fixup,
        // which resumes at label 2.
        unsafe {
            core::arch::asm!(
                "adr {tmp}, 2f",
                "str {tmp}, [{fixup}]",
                "ldtr {val}, [{addr}]",
                "str xzr, [{fixup}]",
                "b 3f",
                "2:",
                "str xzr, [{fixup}]",
                "mov {ok}, #0",
                "mov {val}, #0",
                "3:",
                tmp = out(reg) _,
                fixup = in(reg) fixup_ptr,
                addr = in(reg) uaddr,
                val = out(reg) value,
                ok = inout(reg) ok,
                options(nostack)
            );
        }
        (ok != 0).then_some(value)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn read_u64(&self, task: &CurrentTask, uaddr: u64) -> Option<u64> {
        crate::isa::x86::user_access::read_u64(task, uaddr)
    }

    #[cfg(not(target_os = "none"))]
    fn read_u64(&self, _task: &CurrentTask, uaddr: u64) -> Option<u64> {
        // SAFETY: tests pass the address of a live, aligned u64.
        Some(unsafe { core::ptr::read_volatile(uaddr as *const u64) })
    }
}

/// One aligned, fixup-guarded acquire load for the typed user-copy adapter.
pub(crate) fn atomic_load_u32(task: &CurrentTask, address: u64) -> Option<u32> {
    #[cfg(not(target_os = "none"))]
    {
        let _ = task;
        #[cfg(any(test, feature = "host-test"))]
        if crate::substrate::file::SIMULATE_COPY_FAULT
            .with(|f| f.load(core::sync::atomic::Ordering::Relaxed))
        {
            return None;
        }
        // SAFETY: the adapter checked alignment and retained readable storage.
        Some(
            unsafe { core::sync::atomic::AtomicU32::from_ptr(address as *mut u32) }
                .load(core::sync::atomic::Ordering::Acquire),
        )
    }
    #[cfg(target_os = "none")]
    {
        let value = HardwareUserWord.read_u32(task, address)?;
        #[cfg(target_arch = "aarch64")]
        // SAFETY: order following accesses after the unprivileged word load.
        unsafe {
            core::arch::asm!("dmb ishld", options(nostack, preserves_flags));
        }
        Some(value)
    }
}

/// One guarded compare-exchange. A mismatch returns the observed word;
/// a failed user access returns None without publishing a successful store.
pub(crate) fn atomic_compare_exchange_u32(
    task: &CurrentTask,
    address: u64,
    expected: u32,
    desired: u32,
) -> Option<u32> {
    #[cfg(not(target_os = "none"))]
    {
        let _ = task;
        #[cfg(any(test, feature = "host-test"))]
        if crate::substrate::file::SIMULATE_COPY_FAULT
            .with(|f| f.load(core::sync::atomic::Ordering::Relaxed))
        {
            return None;
        }
        // SAFETY: the adapter checked alignment and retained writable storage.
        let word = unsafe { core::sync::atomic::AtomicU32::from_ptr(address as *mut u32) };
        let observed = word.compare_exchange(
            expected,
            desired,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        );
        Some(match observed {
            Ok(word) | Err(word) => word,
        })
    }
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        crate::isa::x86::user_access::compare_exchange_u32(task, address, expected, desired)
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let fixup = &task.linux.fixup_pc as *const _ as *const u64;
        let mut ok = 1_u64;
        let observed: u32;
        // SAFETY: the adapter checked user read/write permissions. Exclusive
        // instructions have no unprivileged form, so PAN is lowered only for
        // the guarded operand and restored on both completion and fixup.
        // No call, scheduler handoff or owner wait occurs with PAN lowered.
        unsafe {
            core::arch::asm!(
                ".arch_extension pan",
                "mrs {pan}, pan",
                "adr {tmp}, 4f", "str {tmp}, [{fixup}]",
                "msr pan, #0",
                "2:",
                "ldaxr {observed:w}, [{address}]",
                "cmp {observed:w}, {expected:w}", "b.ne 3f",
                "stlxr {status:w}, {desired:w}, [{address}]",
                "cbnz {status:w}, 2b",
                "b 5f",
                "3:", "clrex", "b 5f",
                "4:", "clrex", "mov {ok}, #0", "mov {observed:w}, #0",
                "5:", "msr pan, {pan}", "str xzr, [{fixup}]",
                pan = out(reg) _, tmp = out(reg) _, status = out(reg) _,
                observed = out(reg) observed, address = in(reg) address,
                fixup = in(reg) fixup, expected = in(reg) expected,
                desired = in(reg) desired, ok = inout(reg) ok,
                options(nostack)
            );
        }
        (ok != 0).then_some(observed)
    }
}

/// EL1's switch: system registers by `mrs`/`msr`, FP/SIMD by the audited
/// context leaf (the only FP/SIMD instructions in the image).
#[cfg(target_os = "none")]
pub struct HardwareCpu;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl ThreadCpu for HardwareCpu {
    fn save(&mut self, frame: &TrapFrame, ctx: &mut Aarch64ParkedContext) {
        aarch64_context::save(frame, &mut ctx.native);
        aarch64_context::save_position(frame, ctx);
    }
    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        // SAFETY: EL1 writes the running EL0 thread's stack pointer, which
        // the vector's `eret` resumes on.
        unsafe { crate::isa::aarch64::set_signal_stack(sp) }
    }
    fn load(&mut self, frame: &mut TrapFrame, ctx: &Aarch64ParkedContext) {
        aarch64_context::load(frame, &ctx.native);
        aarch64_context::load_position(frame, ctx);
    }

    fn set_translation(&mut self, ttbr0: u64, ttbr1: u64) {
        // SAFETY: the translation roots of this vCPU. EL1 runs from the EL1
        // region, which every root the host publishes (and the maintenance
        // root) maps identically, so the next fetch translates either way;
        // the `isb` makes the new roots govern everything after it. No TLB
        // maintenance: each address space has its own ASID (TCR_EL1.AS),
        // and a retired ASID is invalidated everywhere before it is reused.
        unsafe {
            core::arch::asm!(
                "msr ttbr0_el1, {a}",
                "msr ttbr1_el1, {b}",
                "isb",
                a = in(reg) ttbr0,
                b = in(reg) ttbr1,
                // Not `nomem`: every access after the switch translates
                // through the new roots and must not move before it.
                options(nostack)
            );
        }
    }

    fn live_ttbr0(&self) -> Option<u64> {
        Some(crate::isa::aarch64::hardware_live_ttbr())
    }

    fn invalidate_asid(&mut self, ttbr0: u64) {
        // SAFETY: TLBI ASIDE1IS takes the ASID in bits 63:48, as TTBR0_EL1
        // holds it; the prior table stores are made visible first, and the
        // invalidation completes on every PE of the Inner Shareable domain
        // before the `isb`.
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi aside1is, {asid}",
                "dsb ish",
                "isb",
                asid = in(reg) ttbr0 & (0xffff << 48),
                options(nostack)
            );
        }
    }

    fn now(&self) -> u64 {
        let value: u64;
        // SAFETY: reading the virtual counter.
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) value, options(nostack, nomem)) };
        value
    }

    fn freq(&self) -> u64 {
        let value: u64;
        // SAFETY: reading the counter frequency.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) value, options(nostack, nomem)) };
        value
    }

    fn set_timer(&mut self, cval: Option<u64>) {
        // SAFETY: the EL1 virtual timer of this vCPU; ENABLE with IMASK
        // clear, or disabled.
        unsafe {
            match cval {
                Some(cval) => core::arch::asm!(
                    "msr cntv_cval_el0, {cval}",
                    "mov {one}, #1",
                    "msr cntv_ctl_el0, {one}",
                    "isb",
                    cval = in(reg) cval,
                    one = out(reg) _,
                    options(nostack, nomem)
                ),
                None => core::arch::asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack, nomem)),
            }
        }
    }

    fn send_sgi(&mut self, sgi1r: u64) {
        // SAFETY: ICC_SGI1R_EL1 (S3_0_C12_C11_5). The run-queue stores the
        // target will read must be visible before it takes the interrupt.
        unsafe {
            core::arch::asm!(
                "dsb ish",
                "msr s3_0_c12_c11_5, {v}",
                "isb",
                v = in(reg) sgi1r,
                options(nostack)
            );
        }
    }

    fn ack_irq(&mut self) -> u32 {
        let intid: u64;
        // SAFETY: ICC_IAR1_EL1 (S3_0_C12_C12_0) acknowledges the highest
        // pending group-1 interrupt (IRQs stay masked at EL1).
        unsafe {
            core::arch::asm!("mrs {}, s3_0_c12_c12_0", out(reg) intid, options(nostack));
        }
        (intid & 0xff_ffff) as u32
    }

    fn end_irq(&mut self, intid: u32) {
        // SAFETY: ICC_EOIR1_EL1 (S3_0_C12_C12_1) completes `intid`.
        unsafe {
            core::arch::asm!(
                "msr s3_0_c12_c12_1, {v}",
                "isb",
                v = in(reg) u64::from(intid),
                options(nostack)
            );
        }
    }

    fn wait_for_interrupt(&mut self) {
        // SAFETY: WFI with IRQs masked at EL1: a pending interrupt ends it.
        unsafe { core::arch::asm!("dsb sy", "wfi", options(nostack)) };
    }

    fn spin(&mut self) {
        core::hint::spin_loop();
    }

    fn own_sgi_target(&self) -> u64 {
        let mpidr: u64;
        // SAFETY: reading this vCPU's affinity.
        unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nostack, nomem)) };
        super::sgi_target_of(mpidr)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl ThreadCpu for HardwareCpu {
    // This ARM TrapFrame/ThreadCtx interface is reached only by the EL1
    // AArch64 entry. CPL0 switches through ZoneRecord<ParkedContextWords>
    // and an authenticated CR3 in cpl0_lifecycle. Reaching these leaves on
    // x86 is an invalid entry-lane mix, never a successful context switch.
    fn save(&mut self, _frame: &TrapFrame, _ctx: &mut Aarch64ParkedContext) {
        crate::isa::x86::fatal_entry_binding()
    }
    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        let _ = sp;
        crate::isa::x86::fatal_entry_binding()
    }
    fn load(&mut self, _frame: &mut TrapFrame, _ctx: &Aarch64ParkedContext) {
        crate::isa::x86::fatal_entry_binding()
    }
    fn set_translation(&mut self, _ttbr0: u64, _ttbr1: u64) {
        crate::isa::x86::fatal_entry_binding()
    }
    fn invalidate_asid(&mut self, _ttbr0: u64) {
        crate::isa::x86::fatal_entry_binding()
    }
    /// CPL0 authenticates CR3 in its own switch; this ARM path never runs.
    fn live_ttbr0(&self) -> Option<u64> {
        None
    }
    fn now(&self) -> u64 {
        let (lo, hi): (u32, u32);
        // SAFETY: RDTSC reads the native monotonic counter.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }
    fn freq(&self) -> u64 {
        crate::isa::x86::interrupt::tsc_frequency()
            .map_or_else(|| crate::isa::x86::fatal_entry_binding(), |f| f.get())
    }
    fn set_timer(&mut self, cval: Option<u64>) {
        use carrick_guest_arch::InterruptBackend;
        let deadline =
            cval.map(|c| carrick_guest_arch::Deadline(carrick_guest_arch::CounterTick::new(c)));
        if <crate::isa::x86::X86Backend as InterruptBackend>::arm_timer(
            &mut crate::isa::x86::X86Backend,
            deadline,
        )
        .is_err()
        {
            crate::isa::x86::fatal_entry_binding();
        }
    }
    fn send_sgi(&mut self, _sgi1r: u64) {
        // An ARM ICC_SGI1R word has no x86 destination interpretation.
        crate::isa::x86::fatal_entry_binding();
    }
    fn send_resched(&mut self, slot: carrick_sched_core::SlotId, _target: u64) {
        if crate::isa::x86::interrupt::send_resched(slot).is_err() {
            crate::isa::x86::fatal_entry_binding();
        }
    }
    fn ack_irq(&mut self) -> u32 {
        use carrick_guest_arch::InterruptBackend;
        let ack = <crate::isa::x86::X86Backend as InterruptBackend>::ack_interrupt(
            &mut crate::isa::x86::X86Backend,
        )
        .unwrap_or_else(|_| crate::isa::x86::fatal_entry_binding());
        match ack.map(|ack| ack.hardware) {
            None => carrick_el1_abi::GIC_SPURIOUS_INTID,
            Some(vector) if vector == u32::from(crate::isa::x86::interrupts::TIMER_VECTOR) => {
                carrick_el1_abi::GIC_VTIMER_INTID
            }
            Some(vector) if vector == u32::from(crate::isa::x86::interrupts::KICK_VECTOR) => {
                carrick_el1_abi::GIC_KICK_INTID
            }
            Some(vector) if vector == u32::from(crate::isa::x86::interrupts::RESCHED_VECTOR) => {
                carrick_el1_abi::GIC_RESCHED_INTID
            }
            Some(_) => crate::isa::x86::fatal_entry_binding(),
        }
    }
    fn end_irq(&mut self, intid: u32) {
        use carrick_guest_arch::InterruptBackend;
        let ack = carrick_guest_arch::InterruptAck {
            reason: carrick_guest_arch::InterruptReason::External,
            hardware: intid,
        };
        if <crate::isa::x86::X86Backend as InterruptBackend>::end_interrupt(
            &mut crate::isa::x86::X86Backend,
            ack,
        )
        .is_err()
        {
            crate::isa::x86::fatal_entry_binding();
        }
    }
    fn wait_for_interrupt(&mut self) {
        // SAFETY: parks until interrupt.
        unsafe { crate::isa::x86::interrupts::hardware::park_until_interrupt() };
    }
    fn spin(&mut self) {
        core::hint::spin_loop();
    }
    /// A CPU that edits a shared address space waits for every CPU running
    /// it to acknowledge the TLB shootdown, and a masked waiter never takes
    /// the IPI: it serves the published requests from its own loop, as a
    /// shootdown sender's wait already does. A CPU with no address space
    /// installed owes none, and that refusal is not an error here.
    fn masked_wait_relax(&mut self) {
        let _ = crate::isa::x86::interrupt::service_shootdowns();
        core::hint::spin_loop();
    }
    fn own_sgi_target(&self) -> u64 {
        crate::isa::x86::context::current_thread_cpu()
            .and_then(|slot| slot.checked_add(1))
            .unwrap_or_else(|| crate::isa::x86::fatal_entry_binding())
    }
}

/// Read the current stack pointer at EL1.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(always)]
pub fn read_current_sp() -> u64 {
    let sp: u64;
    unsafe {
        core::arch::asm!("mov {0}, sp", out(reg) sp, options(nomem, nostack));
    }
    sp
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub fn read_current_sp() -> u64 {
    let sp: u64;
    // SAFETY: CPL0 reads the current stack pointer.
    unsafe {
        core::arch::asm!("mov {0}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    sp
}

/// Guard structure capturing saved DAIF interrupt flags.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub struct IrqGuard {
    #[allow(dead_code)]
    pub saved_daif: u64,
}

#[cfg(all(not(test), not(target_os = "none")))]
static HOST_IRQ_MASKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
std::thread_local! {
    static HOST_IRQ_MASKED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

#[cfg(test)]
fn host_irq_swap(masked: bool) -> bool {
    HOST_IRQ_MASKED.with(|state| state.replace(masked))
}

#[cfg(all(not(test), not(target_os = "none")))]
fn host_irq_swap(masked: bool) -> bool {
    HOST_IRQ_MASKED.swap(masked, core::sync::atomic::Ordering::SeqCst)
}

#[cfg(test)]
fn host_irq_store(masked: bool) {
    HOST_IRQ_MASKED.with(|state| state.set(masked));
}

#[cfg(all(not(test), not(target_os = "none")))]
fn host_irq_store(masked: bool) {
    HOST_IRQ_MASKED.store(masked, core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub fn disable_irq_save() -> IrqGuard {
    let daif: u64;
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    unsafe {
        core::arch::asm!(
            "mrs {0}, daif",
            "msr daifset, #2",
            out(reg) daif,
            options(nomem, nostack)
        );
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    {
        daif = u64::from(host_irq_swap(true));
    }
    IrqGuard { saved_daif: daif }
}

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
impl Drop for IrqGuard {
    fn drop(&mut self) {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        unsafe {
            core::arch::asm!(
                "msr daif, {0}",
                in(reg) self.saved_daif,
                options(nomem, nostack)
            );
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        host_irq_store(self.saved_daif != 0);
    }
}

#[cfg(test)]
mod irq_guard_tests {
    use super::*;
    #[test]
    fn early_return_releases_lock_then_restores_interrupt_mask() {
        host_irq_store(false);
        let lock = crate::lock::SpinLock::new(0_u32);

        fn return_early(lock: &crate::lock::SpinLock<u32>) -> Option<u32> {
            let mut guard = lock.lock_irqsave();
            *guard = 7;
            assert!(HOST_IRQ_MASKED.with(core::cell::Cell::get));
            if *guard == 7 {
                return None;
            }
            Some(*guard)
        }

        assert_eq!(return_early(&lock), None);
        assert!(!HOST_IRQ_MASKED.with(core::cell::Cell::get));
        assert_eq!(*lock.lock(), 7);
    }
}

/// RFLAGS.IF captured before entering a CPL0 metadata critical section.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub struct IrqGuard {
    flags: u64,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub fn disable_irq_save() -> IrqGuard {
    let flags: u64;
    // SAFETY: CPL0 owns RFLAGS.IF; saving it before CLI protects the metadata
    // lock against interrupt reentry on the executing vCPU.
    unsafe { core::arch::asm!("pushfq", "pop {}", "cli", out(reg) flags) };
    IrqGuard { flags }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl Drop for IrqGuard {
    fn drop(&mut self) {
        if self.flags & (1 << 9) != 0 {
            // SAFETY: this guard captured enabled interrupts before the lock;
            // the guard's containing lock guard is dropped before this guard.
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        }
    }
}

/// Non-returning native fatal transport after an entry loses its exact binding.
/// Guest syscall replay or a return through another task is forbidden.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[track_caller]
pub fn fatal_entry_binding(reason: carrick_el1_abi::EntryBindingFatalReason) -> ! {
    let [reason, location] = carrick_el1_abi::EntryBindingFatalDetail::at_caller(reason).encode();
    // SAFETY: this runs at EL1. HVC #3 is the image's fatal boundary, with
    // the established panic sentinel and no guest return/result publication.
    unsafe {
        core::arch::asm!("hvc #3",
            in("x0") carrick_el1_abi::PANIC_SENTINEL,
            in("x1") carrick_el1_abi::ENTRY_BINDING_FATAL_TAG,
            in("x2") reason, in("x3") location,
            options(nostack));
    }
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[track_caller]
pub fn fatal_entry_binding(reason: carrick_el1_abi::EntryBindingFatalReason) -> ! {
    let _ = reason;
    crate::isa::x86::fatal_entry_binding()
}
