//! arm64: GICv3 programmed by the guest as a kernel would, the virtual timer,
//! one vector table. The host starts each CPU at EL1 with the MMU on.
use crate::{Irq, abi::*, on_fault, on_irq};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

const PEER: u64 = 1; // software-generated
const FLUSH: u64 = 2;
const ALARM: u64 = 27; // the virtual timer

global_asm!(
    ".balign 2048",
    "vectors:",
    ".set kind, 0",
    ".rept 16",
    ".balign 128",
    "sub sp, sp, #160",
    "stp x0, x1, [sp]",
    "mov x0, #kind",
    "b trap",
    ".set kind, kind + 1",
    ".endr",
    "trap:",
    "stp x2, x3, [sp, #16]; stp x4, x5, [sp, #32]; stp x6, x7, [sp, #48]",
    "stp x8, x9, [sp, #64]; stp x10, x11, [sp, #80]; stp x12, x13, [sp, #96]",
    "stp x14, x15, [sp, #112]; stp x16, x17, [sp, #128]; stp x18, x30, [sp, #144]",
    "bl {on_trap}",
    "tbnz w0, #0, leave", // only the low bit of a returned bool is defined
    "ldp x2, x3, [sp, #16]; ldp x4, x5, [sp, #32]; ldp x6, x7, [sp, #48]",
    "ldp x8, x9, [sp, #64]; ldp x10, x11, [sp, #80]; ldp x12, x13, [sp, #96]",
    "ldp x14, x15, [sp, #112]; ldp x16, x17, [sp, #128]; ldp x18, x30, [sp, #144]",
    "ldp x0, x1, [sp], #160",
    "eret",
    // enter_user(x0 = slot, x1 = user stack, x2 = entry)
    "enter_user_asm:",
    "stp x19, x20, [sp, #-96]!; stp x21, x22, [sp, #16]; stp x23, x24, [sp, #32]",
    "stp x25, x26, [sp, #48]; stp x27, x28, [sp, #64]; stp x29, x30, [sp, #80]",
    "msr daifset, #2",
    "msr sp_el0, x1; msr elr_el1, x2; msr spsr_el1, xzr",
    "eret",
    // `svc` from user mode: drop the trap frame and return from enter_user.
    "leave:",
    "add sp, sp, #160",
    "ldp x21, x22, [sp, #16]; ldp x23, x24, [sp, #32]; ldp x25, x26, [sp, #48]",
    "ldp x27, x28, [sp, #64]; ldp x29, x30, [sp, #80]; ldp x19, x20, [sp], #96",
    "msr daifclr, #2",
    "ret",
    on_trap = sym on_trap,
);
unsafe extern "C" {
    static vectors: u8;
    fn enter_user_asm(c: &Slot, stack: u64, entry: u64);
}

macro_rules! read {
    ($reg:literal) => {{
        let value: u64;
        // SAFETY: reading this register has no side effect we don't want.
        unsafe { asm!(concat!("mrs {}, ", $reg), out(reg) value) };
        value
    }};
}
macro_rules! write {
    ($reg:literal, $value:expr) => {{
        let value: u64 = $value;
        // SAFETY: this file's fixed registers, with values it owns.
        unsafe { asm!(concat!("msr ", $reg, ", {}"), in(reg) value) }
    }};
}
/// Device registers. Only plain loads and stores: a hypervisor can't decode
/// the address-updating forms a compiler may pick for a volatile access.
fn get(address: u64) -> u64 {
    let value: u64;
    // SAFETY: a register of this machine's interrupt controller.
    unsafe { asm!("ldr {:w}, [{}]", out(reg) value, in(reg) address) };
    value
}
fn put(address: u64, value: u64) {
    // SAFETY: as above.
    unsafe { asm!("str {:w}, [{}]", in(reg) value, in(reg) address) }
}

/// Returns true to leave user mode.
extern "C" fn on_trap(kind: u64) -> bool {
    if kind & 3 == 1 {
        let id = read!("s3_0_c12_c12_0"); // ICC_IAR1_EL1
        match id {
            PEER => on_irq(Irq::Peer),
            FLUSH => on_irq(Irq::Flush),
            ALARM => {
                write!("cntv_ctl_el0", 0);
                on_irq(Irq::Alarm)
            }
            32..1020 => on_irq(Irq::Host),
            _ => return false, // spurious
        }
        write!("s3_0_c12_c12_1", id); // ICC_EOIR1_EL1
        return false;
    }
    let syndrome = read!("esr_el1");
    let class = syndrome >> 26;
    if kind == 8 && class == 0x15 {
        return true;
    }
    let address = if class == 0x24 || class == 0x25 { read!("far_el1") } else { 0 };
    on_fault(class, syndrome, read!("elr_el1"), address);
    false
}

/// What a kernel's own interrupt-controller driver does at boot.
pub fn init(c: &'static Slot) {
    write!("vbar_el1", &raw const vectors as u64);
    write!("tpidr_el1", c as *const Slot as u64);
    if read!("id_aa64mmfr0_el1") >> 4 & 15 == 2 {
        write!("tcr_el1", read!("tcr_el1") | 1 << 36); // use all 16 bits of id
    }
    if c.id == 0 {
        put(GICD, 0x12); // affinity routing, group 1
        while get(GICD) >> 31 != 0 {}
        for cpu in 0..MAX_CPUS as u64 {
            for id in [SPI_FIRST + cpu, MSI_FIRST + cpu] {
                let (bit, word) = (1 << (id % 32), GICD + id / 32 * 4);
                put(word + 0x80, get(word + 0x80) | bit); // group 1
                let edge = GICD + 0xc00 + id / 16 * 4;
                put(edge, get(edge) | 2 << (id % 16 * 2));
                priority(GICD + 0x400, id);
                // Route it, by affinity: this register is 64 bits wide.
                // SAFETY: as `put`.
                unsafe { asm!("str {}, [{}]", in(reg) cpu, in(reg) GICD + 0x6000 + id * 8) };
                put(word + 0x100, bit); // enable
            }
        }
    }
    // Find this CPU's redistributor by affinity, then wake it.
    let mut mine = GICR;
    loop {
        let kind: u64;
        // SAFETY: as `get`, but 64 bits wide.
        unsafe { asm!("ldr {}, [{}]", out(reg) kind, in(reg) mine + 8) };
        if kind >> 32 == c.id {
            break;
        }
        mine += 0x2_0000;
    }
    put(mine + 0x14, get(mine + 0x14) & !2);
    while get(mine + 0x14) & 4 != 0 {}
    put(mine + 0x1_0080, 0xffff_ffff); // group 1
    [PEER, FLUSH, ALARM].iter().for_each(|&id| priority(mine + 0x1_0400, id));
    put(mine + 0x1_0100, 1 << PEER | 1 << FLUSH | 1 << ALARM);
    write!("s3_0_c12_c12_5", 7); // ICC_SRE_EL1: system registers
    barrier();
    write!("s3_0_c4_c6_0", 0xff); // ICC_PMR_EL1: every priority
    write!("s3_0_c12_c12_7", 1); // ICC_IGRPEN1_EL1
    barrier();
    irqs_on();
}
fn priority(table: u64, id: u64) {
    let (at, shift) = (table + id / 4 * 4, id % 4 * 8);
    put(at, get(at) & !(0xff << shift) | 0x80 << shift);
}
fn barrier() {
    // SAFETY: only orders.
    unsafe { asm!("dsb sy; isb") }
}

pub fn me() -> &'static Slot {
    // SAFETY: set to this CPU's slot in `init`.
    unsafe { &*(read!("tpidr_el1") as *const Slot) }
}
pub fn now() -> u64 {
    // SAFETY: the ISB keeps the read from moving before earlier work.
    unsafe { asm!("isb") };
    read!("cntvct_el0")
}
pub fn irqs_on() {
    // SAFETY: the vectors are live.
    unsafe { asm!("msr daifclr, #2; isb") }
}
pub fn irqs_off() {
    // SAFETY: always allowed at EL1.
    unsafe { asm!("msr daifset, #2") }
}
/// Idle only if `nothing` is still true with interrupts off. A pending
/// interrupt ends WFI even while masked, so none is missed in between.
pub fn idle_while(c: &Slot, nothing: impl Fn() -> bool, broken: bool) {
    if !broken {
        irqs_off();
    }
    if nothing() {
        c.idle_since.store(now(), SeqCst);
        // SAFETY: an interrupt ends WFI.
        unsafe { asm!("dsb sy; wfi") };
        if !broken {
            irqs_on(); // take it here, while `idle_since` still says idle
        }
        c.idle_since.store(0, SeqCst);
    }
    irqs_on();
}
pub fn host(code: u64) {
    // SAFETY: leaves for the host's CPU thread, which returns past the HVC.
    unsafe { asm!("hvc #0", in("x0") code) }
}
pub fn kernel_bell() {
    on_fault(997, 0, 0, 0) // HVF has none
}
/// A register the hypervisor emulates itself.
pub fn kernel_exit() {
    get(GICD + 4); // read-only: the controller's type
}
pub fn interrupt(mask: u64, kind: Irq) {
    let id = if matches!(kind, Irq::Flush) { FLUSH } else { PEER };
    barrier();
    write!("s3_0_c12_c11_5", id << 24 | mask); // ICC_SGI1R_EL1
    barrier();
}
pub fn nmi(_: u64) {
    on_fault(996, 0, 0, 0) // not offered here
}
pub fn set_alarm(due: u64) {
    write!("cntv_cval_el0", due);
    write!("cntv_ctl_el0", 1);
    barrier();
}
pub fn flush_local(address: u64) {
    // SAFETY: only drops cached translations.
    unsafe { asm!("dsb ishst; tlbi vaae1, {}; dsb nsh; isb", in(reg) address >> 12) }
}
pub fn parked(_: &Slot, _: bool) -> bool {
    false // HVF doesn't say, and the hardware broadcast needn't know
}
pub fn flush_everywhere(address: u64) {
    // SAFETY: only drops cached translations, on every CPU.
    unsafe { asm!("dsb ishst; tlbi vaae1is, {}; dsb ish; isb", in(reg) address >> 12) }
}
pub fn map_page(entry: &AtomicU64, frame: u64) {
    // Valid page, accessed, shareable, both levels read and write, no execute.
    entry.store(frame | 0x743 | 3 << 53, SeqCst);
    barrier();
}
pub fn facts() -> [u64; 7] {
    [
        read!("id_aa64mmfr0_el1"),
        read!("ctr_el0"),
        read!("id_aa64mmfr1_el1"),
        read!("id_aa64mmfr2_el1"),
        read!("id_aa64isar0_el1"),
        read!("id_aa64pfr0_el1"),
        read!("cntfrq_el0"),
    ]
}
pub fn table(pa: u64) -> u64 {
    pa | 3
}
pub fn private_page(pa: u64) -> u64 {
    pa | 0xf03 | 3 << 53 // not global: tagged with the current id
}
pub fn switch_space(root: u64, id: u64) {
    barrier();
    write!("ttbr0_el1", root | id << 48);
    barrier();
}
pub fn flush_ids(how: u64) {
    // SAFETY: only drops cached translations.
    unsafe {
        match how {
            0 => {}
            1 => asm!("dsb nshst; tlbi vmalle1; dsb nsh; isb"),
            _ => asm!("dsb ishst; tlbi vmalle1is; dsb ish; isb"),
        }
    }
}
pub fn map_code(entry: &AtomicU64, frame: u64) {
    entry.store(frame | 0x783 | 1 << 54, SeqCst); // read-only, runs at EL1
    barrier();
}
pub fn function_returning(value: u64) -> u64 {
    0x5280_0000 | value << 5 | 0xd65f_03c0 << 32 // mov w0, #value; ret
}
/// The architecture's sequence for new code, by one address.
pub fn publish_code(at: u64) {
    // SAFETY: cache maintenance on mapped memory.
    unsafe { asm!("dc cvau, {0}; dsb ish; ic ivau, {0}; dsb ish; isb", in(reg) at) }
}
pub fn publish_all_code() {
    // SAFETY: as above, then every CPU's whole instruction cache.
    unsafe { asm!("dc cvau, {0}; dsb ish; ic ialluis; dsb ish; isb", in(reg) CODE) }
}
pub fn forget_fetched_code() {
    // SAFETY: refetches from here on.
    unsafe { asm!("isb") }
}
pub fn enter_user(c: &Slot) {
    let stack = STACKS + c.id * STACK_SIZE + STACK_SIZE / 2;
    // SAFETY: returns when user code runs `svc`.
    unsafe { enter_user_asm(c, stack, crate::user_main as *const () as u64) }
}
pub fn leave_user() -> ! {
    // SAFETY: the one call user mode may make; never returns here.
    unsafe { asm!("svc #0", options(noreturn)) }
}
