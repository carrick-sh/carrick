//! Segments, the task state and the gates. The CPU insists on all three, and uses them for one thing
//! each: which level runs, which stack an exception takes, and where it goes.
use super::write_msr;
use crate::trap;
use carrick_wire::{MAX_CPUS, check, wrong, x86::*};
use core::{
    arch::{asm, x86_64::__cpuid_count},
    sync::atomic::{AtomicU64, Ordering::*},
};

const KERNEL_CODE: u64 = START_CODE as u64;
/// Where a program finds itself, on Linux and on NT alike. The last two bits are its level.
pub(super) const USER_DATA: u16 = 0x2b;
pub(super) const USER_CODE: u16 = 0x33;
/// The first task state's place. Each takes two.
const FIRST_TASK: usize = 8;

/// One for all CPUs. The CPU marks its own task state there as busy.
static SEGMENTS: [AtomicU64; FIRST_TASK + 2 * MAX_CPUS] = {
    let mut all = [const { AtomicU64::new(0) }; FIRST_TASK + 2 * MAX_CPUS];
    all[START_CODE as usize / 8] = AtomicU64::new(0x00af_9b00_0000_ffff);
    all[START_DATA as usize / 8] = AtomicU64::new(0x00cf_9300_0000_ffff);
    all[USER_DATA as usize / 8] = AtomicU64::new(0x00cf_f300_0000_ffff);
    all[USER_CODE as usize / 8] = AtomicU64::new(0x00af_fb00_0000_ffff);
    all
};
static GATES: [[AtomicU64; 2]; 256] = [const { [const { AtomicU64::new(0) }; 2] }; 256];

/// What the CPU reads to find a stack.
#[repr(C, align(128))]
pub(super) struct TaskState([u32; 26]);
impl TaskState {
    /// Everything that comes from a program lands on `stack`, and so does what must not use the
    /// stack it finds.
    pub(super) const fn new(stack: u64) -> TaskState {
        let mut all = [0; 26];
        (all[1], all[2]) = ((stack & 0xffff_ffff) as u32, (stack >> 32) as u32);
        (all[9], all[10]) = (all[1], all[2]);
        all[25] = 104 << 16; // no ports
        TaskState(all)
    }
}

/// Where each of the 256 exceptions and interrupts goes. For one CPU, before any other needs it.
pub(super) fn init_gates() {
    unsafe extern "C" {
        static traps: u8;
    }
    for (n, gate) in GATES.iter().enumerate() {
        let to = &raw const traps as u64 + n as u64 * 16;
        // A program may cause a breakpoint itself, and nothing else.
        let level = if n == 3 { USER_CODE as u64 & 3 } else { 0 };
        // These can come where the stack in use may be a program's or full: single steps, an
        // interrupt that can't be masked, a fault while a fault is reported, failing hardware.
        let own_stack = matches!(n as u64, 1 | 2 | trap::DOUBLE_FAULT | 18) as u64;
        let kind = 0x8e | level << 5;
        let low = to & 0xffff | KERNEL_CODE << 16 | own_stack << 32 | kind << 40;
        gate[0].store(low | (to >> 16 & 0xffff) << 48, Relaxed);
        gate[1].store(to >> 32, Relaxed);
    }
}
pub(super) fn load(id: usize, task: &'static TaskState) {
    let at = &raw const *task as u64;
    let place = FIRST_TASK + 2 * id;
    let low = 103 | (at & 0xff_ffff) << 16 | 0x89 << 40 | (at >> 24 & 0xff) << 56;
    SEGMENTS[place].store(low, Relaxed);
    SEGMENTS[place + 1].store(at >> 32, Relaxed);
    /// What `LGDT` and `LIDT` read.
    #[repr(C, packed(2))]
    struct Table {
        last: u16,
        at: u64,
    }
    const fn last(len: usize) -> u16 {
        check(len <= 1 << 16, "a table has at most 64 KiB");
        ((len as u64 - 1) & 0xffff) as u16
    }
    let segments = Table {
        last: const { last(size_of_val(&SEGMENTS)) },
        at: &raw const SEGMENTS as u64,
    };
    let gates = Table {
        last: const { last(size_of_val(&GATES)) },
        at: &raw const GATES as u64,
    };
    // SAFETY: both tables live for ever. The segments that this code runs in stay as they were.
    // Loading `LDTR` with the null selector marks it invalid/unusable (Intel SDM Vol. 3A Table 9-1
    // and `LLDT`; AMD64 APM Vol. 2 Table 14-1 and pub 55449 erratum 1053), and the data selectors
    // are zeroed so no program finds the kernel's.
    unsafe {
        asm!(
            "lgdt [{segments}]",
            "lidt [{gates}]",
            "ltr {task:x}",
            "lldt {zero:x}",
            "mov ds, {zero:e}",
            "mov es, {zero:e}",
            "mov fs, {zero:e}",
            "mov gs, {zero:e}",
            segments = in(reg) &segments,
            gates = in(reg) &gates,
            task = in(reg) place * 8,
            zero = in(reg) 0u32,
        );
    }
    init_syscall();
}
/// Without this, a program can ask where these tables are, and what `CR0` says. `CR4.UMIP` takes `SGDT`, `SIDT`,
/// `SLDT`, `STR` and `SMSW` away from it, and each is a general-protection fault then (Intel SDM Vol. 3A, 2.5 and
/// Table 2-3). A CPU that doesn't have it refuses the bit, so it can't be in the kernel file's first registers.
/// There a program can read them, as on Linux. On an older Intel host without it, KVM may imitate UMIP and yet be unable
/// to stop `SMSW`. Nobody has confirmed that, and `a_program_cant_read_the_tables_places` would fail there.
///
/// It comes after `wrgsbase`: a fault here finds this CPU's own data then, and the crash record has the right cause.
pub(super) fn hide_tables() {
    const UMIP: u64 = 1 << 11;
    let has = __cpuid_count(7, 0).ecx & 1 << 2 != 0;
    if !has || wrong!(UmipStaysOff) {
        return;
    }
    // SAFETY: the CPU says that it has this bit, and the kernel uses none of the five in a program's name.
    unsafe {
        asm!(
            "mov {all}, cr4",
            "or {all}, {umip}",
            "mov cr4, {all}",
            all = out(reg) _,
            umip = const UMIP,
            options(nostack),
        )
    }
}
/// The SYSCALL instruction has gates of its own.
fn init_syscall() {
    const STAR: u32 = 0xc000_0081;
    const LSTAR: u32 = 0xc000_0082;
    const FMASK: u32 = 0xc000_0084;
    unsafe extern "C" {
        fn syscall_entry();
    }
    // It takes the kernel's stack segment from the place after the code. Nobody uses SYSRET.
    write_msr(STAR, KERNEL_CODE << 32);
    write_msr(LSTAR, syscall_entry as *const () as u64);
    let interrupts = if wrong!(SyscallLeavesInterruptsOn) {
        0
    } else {
        super::INTERRUPTS
    };
    write_msr(FMASK, super::USER_FLAGS | interrupts);
}
