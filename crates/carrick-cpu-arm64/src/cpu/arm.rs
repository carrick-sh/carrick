//! The CPU's own registers, its interrupt controller (GICv3), its timer, and its caches.
use super::{MASKS, crash, here, window};
use carrick_arch::{CpuHead, CpuId, Frame, Gpa, PAGE};
use carrick_wire::{BootRecord, arm64, wrong};
use core::{
    arch::asm,
    sync::atomic::{AtomicBool, Ordering::*},
};

/// Interrupt numbers. The first is sent by another CPU, the second is the virtual timer's.
const WAKE: u64 = 1;
const ALARM: u64 = 27;
/// From here on they come from outside the CPUs, up to where the special numbers begin.
const OUTSIDE: u64 = 32;
const SPECIAL: u64 = 1020;

macro_rules! read {
    ($reg:literal) => {{
        let value: u64;
        // SAFETY: reading this register has no side effect we don't want.
        unsafe { core::arch::asm!(concat!("mrs {}, ", $reg), out(reg) value) };
        value
    }};
}
macro_rules! write {
    ($reg:literal, $value:expr) => {{
        let value: u64 = $value;
        // SAFETY: this crate's fixed registers, with values it owns.
        unsafe { core::arch::asm!(concat!("msr ", $reg, ", {}"), in(reg) value) }
    }};
}
pub(super) use {read, write};

/// A register of the interrupt controller, 32 bits wide unless it says otherwise.
///
/// Only plain loads and stores: a hypervisor can't decode the address-updating forms that a
/// compiler may pick for a volatile access.
#[derive(Clone, Copy)]
struct Device(u64);
impl Device {
    fn new(at: Gpa) -> Device {
        Device(window(at).as_ptr() as u64)
    }
    fn at(self, offset: u64) -> Device {
        Device(self.0 + offset)
    }
    fn get(self) -> u64 {
        let value: u64;
        // SAFETY: a register of this machine's interrupt controller.
        unsafe { asm!("ldr {:w}, [{}]", out(reg) value, in(reg) self.0) };
        value
    }
    /// # Safety
    /// Writing this register and value must be valid for the interrupt controller.
    unsafe fn put(self, value: u64) {
        // SAFETY: the caller's promise.
        unsafe { asm!("str {:w}, [{}]", in(reg) value, in(reg) self.0) }
    }
    fn get_64(self) -> u64 {
        let value: u64;
        // SAFETY: as above.
        unsafe { asm!("ldr {}, [{}]", out(reg) value, in(reg) self.0) };
        value
    }
    /// # Safety
    /// Writing this register and value must be valid for the interrupt controller.
    unsafe fn put_64(self, value: u64) {
        // SAFETY: the caller's promise.
        unsafe { asm!("str {}, [{}]", in(reg) value, in(reg) self.0) }
    }
    /// # Safety
    /// Modifying these bits must be valid for the interrupt controller.
    unsafe fn change(self, clear: u64, set: u64) {
        // SAFETY: the caller's promise.
        unsafe { self.put(self.get() & !clear | set) }
    }
    /// One interrupt's place in a table that starts here and gives each `bits` bits.
    fn field(self, id: u64, bits: u64) -> (Device, u64) {
        (self.at(id * bits / 32 * 4), id * bits % 32)
    }
}

/// On every interrupt, with interrupts masked. It only says what came, and never waits.
pub(super) extern "C" fn on_interrupt() {
    let id = read!("s3_0_c12_c12_0"); // ICC_IAR1_EL1
    let what = match id {
        WAKE => 0, // whoever sent it has set the bit
        ALARM => {
            set_alarm(None);
            CpuHead::ALARM
        }
        OUTSIDE..SPECIAL => CpuHead::HOST,
        _ => return, // it went away before we asked
    };
    here().head.pending.fetch_or(what, SeqCst);
    write!("s3_0_c12_c12_1", id); // ICC_EOIR1_EL1
}

/// Where the backend put the controller, and the first of the interrupts it raises for the host.
/// CPU `n` gets the one `n` places after it.
struct Controller {
    distributor: Device,
    redistributors: Device,
    first: u64,
}
impl Controller {
    fn of(record: &BootRecord) -> Controller {
        let device = |place| Device::new(Gpa(record.platform[place]));
        Controller {
            distributor: device(arm64::DISTRIBUTOR),
            redistributors: device(arm64::REDISTRIBUTORS),
            first: record.platform[arm64::HOST_INTERRUPT],
        }
    }
}
fn priority(table: Device, id: u64) {
    let (at, shift) = table.field(id, 8);
    // SAFETY: `table` is a GIC priority array and `id` is a valid interrupt number.
    unsafe { at.change(0xff << shift, 0x80 << shift) };
}

/// What only one CPU may do, before any of them takes an interrupt.
pub(super) fn init_controller(record: &BootRecord) {
    let c = Controller::of(record);
    // SAFETY: CPU 0 owns distributor initialization before `READY`.
    unsafe { c.distributor.put(0x12) }; // affinity routing, group 1
    while c.distributor.get() >> 31 != 0 {}
    for id in (c.first..).take(record.cpus as usize) {
        let (at, shift) = c.distributor.at(0x80).field(id, 1);
        // SAFETY: CPU 0 configures each host SPI in group 1, edge-triggered, default priority.
        unsafe { at.change(0, 1 << shift) }; // group 1
        let (at, shift) = c.distributor.at(0xc00).field(id, 2);
        // SAFETY: as above.
        unsafe { at.change(0, 2 << shift) }; // one interrupt for each time it is raised
        priority(c.distributor.at(0x400), id);
    }
    barrier();
}
/// Each CPU's own part. Returns its address in the controller.
pub(super) fn init_interrupts(record: &BootRecord, id: CpuId) -> u64 {
    let c = Controller::of(record);
    // The four levels of its address, as one number.
    let mpidr = read!("mpidr_el1");
    let affinity = mpidr & 0xff_ffff | (mpidr >> 32 & 0xff) << 24;
    // Find this CPU's redistributor by that, then wake it.
    let mut mine = c.redistributors;
    loop {
        let kind = mine.at(8).get_64();
        if kind >> 32 == affinity {
            break;
        }
        crash::holds(kind & 0x10 == 0, "this CPU has no redistributor");
        mine = mine.at(if kind & 2 == 0 { 0x2_0000 } else { 0x4_0000 });
    }
    // SAFETY: `mine` is this CPU's own redistributor (`GICR_WAKER.ProcessorSleep`).
    unsafe { mine.at(0x14).change(2, 0) };
    while mine.at(0x14).get() & 4 != 0 {}
    let private = mine.at(0x1_0000);
    // SAFETY: this CPU owns its redistributor's SGI/PPI registers.
    unsafe { private.at(0x80).put(0xffff_ffff) }; // group 1
    priority(private.at(0x400), WAKE);
    priority(private.at(0x400), ALARM);
    // SAFETY: as above.
    unsafe { private.at(0x100).put(1 << WAKE | 1 << ALARM) };
    write!("s3_0_c12_c12_5", 7); // ICC_SRE_EL1: system registers
    barrier();
    write!("s3_0_c4_c6_0", 0xff); // ICC_PMR_EL1: every priority
    write!("s3_0_c12_c12_7", 1); // ICC_IGRPEN1_EL1
    // The host's interrupt for this CPU comes here.
    let host = c.first + id.0 as u64;
    // SAFETY: each CPU owns its own `GICD_IROUTER[host]` and write-1-to-enable bit.
    unsafe {
        c.distributor
            .at(0x6000 + host * 8)
            .put_64(mpidr & 0xff_00ff_ffff);
        let (at, shift) = c.distributor.at(0x100).field(host, 1);
        at.put(1 << shift);
    }
    barrier();
    affinity
}
/// Interrupts the CPU that has this address.
pub(super) fn interrupt(affinity: u64) {
    let [target, one, two, three] = [0, 8, 16, 24].map(|shift| affinity >> shift & 0xff);
    let one = if wrong!(AWakeStaysInTheFirst16) {
        0
    } else {
        one
    };
    let cluster = three << 48 | two << 32 | one << 16 | (target / 16) << 44;
    barrier(); // what we want it to see comes first
    write!("s3_0_c12_c11_5", cluster | WAKE << 24 | 1 << (target % 16)); // ICC_SGI1R_EL1
    barrier();
}

fn barrier() {
    // SAFETY: only orders.
    unsafe { asm!("dsb sy; isb") }
}
pub(super) fn now() -> u64 {
    // SAFETY: the ISB keeps the read from moving before earlier work.
    unsafe { asm!("isb") };
    read!("cntvct_el0")
}
pub(super) fn set_alarm(due: Option<u64>) {
    if let Some(due) = due {
        write!("cntv_cval_el0", due);
    }
    write!("cntv_ctl_el0", due.is_some() as u64);
    barrier();
}
pub(super) fn unmask() {
    // SAFETY: the vectors are live. The ISB lets a waiting interrupt in here.
    unsafe { asm!("msr daifclr, #{}; isb", const MASKS) }
}
pub(super) fn mask() {
    // SAFETY: always allowed here.
    unsafe { asm!("msr daifset, #2") }
}
/// Sleeps unless there is something to do. A pending interrupt ends WFI even while masked, so none
/// is missed between the check and the sleep.
pub(super) fn idle() {
    let pending = &here().head.pending;
    while pending.load(SeqCst) == 0 {
        mask();
        if pending.load(SeqCst) == 0 {
            // SAFETY: an interrupt ends WFI.
            unsafe { asm!("dsb sy; wfi") };
        }
        unmask(); // it is taken here
    }
}

/// The hardware tells every CPU, but only [`finish_flush`] knows that they have all done it. `vae1is` and `aside1is` also drop
/// what a CPU remembers of the tables above a page. `vale1is` wouldn't.
///
/// An entry goes from one page to another in the steps that the Arm manual wants (DDI 0487N.a, D8.17.2, R_DDMVT). The
/// caller has taken the old one out. The barrier here shows that to every CPU's walks before the CPUs forget the old
/// one. `finish_flush` waits for them. Then comes the new entry, and [`publish_entries`].
pub(super) fn start_flush(id: u64, first: u64, pages: usize) {
    /// From here on it's quicker to drop the whole space than to name its pages.
    const MANY: usize = 512;
    /// `TLBI` takes only so many bits of a page's number. Those above say something else.
    const PAGE_NUMBER: u64 = (1 << 44) - 1;
    // SAFETY: only drops cached translations.
    unsafe {
        asm!("dsb ishst");
        if pages < MANY {
            for page in 0..pages as u64 {
                asm!("tlbi vae1is, {}", in(reg) id << 48 | ((first >> 12) + page) & PAGE_NUMBER);
            }
        } else {
            asm!("tlbi aside1is, {}", in(reg) id << 48);
        }
    }
}
pub(super) fn finish_flush() {
    if wrong!(FlushSkipsBarrier) {
        return;
    }
    // SAFETY: only waits. After the first every other CPU has finished, and this one after both (DDI 0487N.a, D8.17.9,
    // I_YNJCP and I_BLDZX).
    unsafe { asm!("dsb ish; isb") }
}
pub(super) fn publish_entries() {
    // SAFETY: only waits. The first makes the entries visible to every CPU's walks. Only the CPU that wrote them can do
    // that (DDI 0487N.a, D8.2.6.1, R_SPVBD). The second makes this CPU's next instructions look after that.
    unsafe { asm!("dsb ishst; isb") }
}
/// Makes `table` the program's half of the address space, on this CPU.
///
/// # Safety
/// `table` must be a valid, zeroed-or-user-only L0 page table that remains live until this CPU
/// activates another table.
pub(super) unsafe fn switch_space(table: Gpa, id: u64) {
    barrier();
    write!("ttbr0_el1", table.0 | id << 48);
    // SAFETY: only drops cached translations, which may be another space's: they share one id.
    unsafe { asm!("isb; tlbi aside1, {}; dsb nsh; isb", in(reg) id << 48) }
}

/// False unless any CPU reports an instruction cache that isn't indexed by physical address alone.
/// Then a line can be there under another address than ours, and only clearing everything is sure
/// to find it.
static CLEAR_WHOLE_CACHE: AtomicBool = AtomicBool::new(false);
/// Reads what this CPU can do, and lets it use the whole of its address-space ids and its physical
/// addresses. The registers that a kernel file asks for work on every CPU, so they ask for little.
pub(super) fn init_memory() {
    let has = read!("id_aa64mmfr0_el1");
    let (reach, ids) = (has & 15, has >> 4 & 15);
    let mut control = read!("tcr_el1") & !(7 << 32 | 1 << 36);
    control |= reach.min(5) << 32; // 48 bits at most
    if ids == 2 {
        control |= 1 << 36; // 16 bits instead of 8
    }
    write!("tcr_el1", control);
    // SAFETY: only drops cached translations, which may depend on what was there.
    unsafe { asm!("isb; tlbi vmalle1; dsb nsh; isb") }
    const PHYSICAL: u64 = 3;
    // `CTR_EL0.L1Ip` (bits 15:14): `0b11` is PIPT.
    if read!("ctr_el0") >> 14 & 3 != PHYSICAL {
        CLEAR_WHOLE_CACHE.store(true, Relaxed);
    }
}
/// The architecture's sequence for new code.
pub(super) fn publish_code(frame: Frame) {
    let kind = read!("ctr_el0");
    let lines = |log: u64| {
        let start = window(frame.start()).as_ptr() as u64;
        (start..start + PAGE as u64).step_by(4 << (log & 15))
    };
    // SAFETY: cache maintenance on memory that is always mapped.
    unsafe {
        lines(kind >> 16).for_each(|at| asm!("dc cvau, {}", in(reg) at));
        asm!("dsb ish");
        if CLEAR_WHOLE_CACHE.load(Relaxed) {
            asm!("ic ialluis");
        } else {
            lines(kind).for_each(|at| asm!("ic ivau, {}", in(reg) at));
        }
        asm!("dsb ish; isb");
    }
}
