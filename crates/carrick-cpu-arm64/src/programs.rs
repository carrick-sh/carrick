//! Machine code for `carrick-bare`'s tests, and what it should do. Every CPU leaf has a module
//! like this with the same names, so that the tests name no CPU.
use crate::{Arm64, Extra, Regs};
use carrick_arch::{Arch, CpuId, Frame, PAGE, Pages, SavedSp, Trap, UserFault, UserVa};
use core::{
    arch::{asm, global_asm},
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

/// The kernel that the tests stand in for.
pub type Cpu = Arm64;

macro_rules! program {
    ($(#[$doc:meta])* $name:ident, $($line:literal),+ $(,)?) => {
        global_asm!(
            ".pushsection .rodata.programs, \"a\"",
            ".balign 4",
            concat!(".global program_", stringify!($name), ", program_", stringify!($name), "_end"),
            concat!("program_", stringify!($name), ":"),
            $($line,)+
            concat!("program_", stringify!($name), "_end:"),
            ".popsection",
        );
        $(#[$doc])*
        #[expect(
            clippy::disallowed_methods,
            reason = "only the assembler knows how long the program is"
        )]
        pub fn $name() -> &'static [u8] {
            unsafe extern "C" {
                #[link_name = concat!("program_", stringify!($name))]
                static START: u8;
                #[link_name = concat!("program_", stringify!($name), "_end")]
                static END: u8;
            }
            let (start, end) = (&raw const START, &raw const END);
            // SAFETY: the assembler's bytes between the two, which nothing changes.
            unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
        }
    };
}

program!(
    /// Adds a different number to each register, and goes on to what comes after it. Run it many
    /// times over, and any register that is lost on the way, at any moment, comes out wrong.
    count,
    ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
    "add x\\n, x\\n, #\\n + 1",
    ".endr",
    "add sp, sp, #16",
);
/// What [`count`] does when it runs `times` over.
pub fn counted(regs: &mut Regs, times: u64) {
    for (register, n) in regs.general.iter_mut().zip(1..) {
        *register = register.wrapping_add(times * n);
    }
    regs.sp = regs.sp.wrapping_add(times * 16);
    regs.pc += times * count().len() as u64;
}
program!(
    /// Adds each of the four flags to a register of its own, sets them all anew, and calls the
    /// kernel.
    call,
    "cinc x0, x0, mi",
    "cinc x1, x1, eq",
    "cinc x2, x2, cs",
    "cinc x3, x3, vs",
    "adds xzr, x4, #0",
    "svc #0x1234",
);
/// What [`call`] does.
pub fn called(regs: &mut Regs) -> Trap {
    for (register, bit) in regs.general.iter_mut().zip([31, 30, 29, 28]) {
        *register = register.wrapping_add(regs.flags >> bit & 1);
    }
    let (negative, zero) = (regs.general[4] >> 63, regs.general[4] == 0);
    regs.flags = negative << 31 | (zero as u64) << 30;
    regs.pc += call().len() as u64;
    Trap::Syscall { imm: 0x1234 }
}

/// Gives every register but the program counter a value that a program could have left there. Of the
/// flags, only the four conditions: not every CPU has the others.
pub fn fill(regs: &mut Regs, mut value: impl FnMut() -> u64) {
    regs.general.fill_with(&mut value);
    regs.sp = value();
    regs.flags = value() & (0xf << 28);
}

/// The first register that differs: the general ones by number, then the stack pointer, the program
/// counter and the flags. With what it has, and what it should have.
pub fn first_difference(is: &Regs, want: &Regs) -> Option<(usize, u64, u64)> {
    let all = |regs: &Regs| {
        let [sp, pc, flags] = [regs.sp, regs.pc, regs.flags];
        let general = regs.general.into_iter();
        general.chain([sp, pc, flags])
    };
    let mut pairs = all(is).zip(all(want)).enumerate();
    pairs.find_map(|(n, (is, want))| (is != want).then_some((n, is, want)))
}

/// Gives the state that is saved only at a switch a value that a program could have left there.
pub fn fill_extra(extra: &mut Extra, mut value: impl FnMut() -> u64) {
    let vector = || (value() as u128) << 64 | value() as u128;
    extra.vectors.fill_with(vector);
    extra.fpcr = value() & (0x7 << 22 | 3 << 25); // how to round, and what to do with odd numbers
    extra.fpsr = value() & 0x9f; // what has happened
    extra.tpidr = value();
}

global_asm!(
    ".pushsection .text",
    ".global full_switch",
    "full_switch:",
    "stp x29, x30, [sp, #-112]!",
    "stp x19, x20, [sp, #16]",
    "stp x21, x22, [sp, #32]",
    "stp x23, x24, [sp, #48]",
    "stp x25, x26, [sp, #64]",
    "stp x27, x28, [sp, #80]",
    "str x0, [sp, #96]",
    ".irp n, 19,20,21,22,23,24,25,26,27,28,29",
    "add x\\n, x0, #\\n",
    ".endr",
    "mov x0, x1",
    "mov x1, x2",
    "blr x3",
    "ldr x1, [sp, #96]",
    "mov x0, xzr",
    ".irp n, 19,20,21,22,23,24,25,26,27,28,29",
    "sub x2, x\\n, x1",
    "cmp x2, #\\n",
    "cinc x0, x0, ne",
    ".endr",
    "ldp x19, x20, [sp, #16]",
    "ldp x21, x22, [sp, #32]",
    "ldp x23, x24, [sp, #48]",
    "ldp x25, x26, [sp, #64]",
    "ldp x27, x28, [sp, #80]",
    "ldp x29, x30, [sp], #112",
    "ret",
    ".popsection",
);
/// Fills every register that a function must keep, switches from this thread, and counts how many
/// are wrong when somebody switches back.
///
/// # Safety
/// As for [`Arch::switch`].
pub unsafe fn switch_with_full_registers(seed: u64, from: *mut SavedSp, to: SavedSp) -> u64 {
    type Switch = unsafe extern "C" fn(*mut SavedSp, SavedSp);
    unsafe extern "C" {
        fn full_switch(seed: u64, from: *mut SavedSp, to: SavedSp, switch: Switch) -> u64;
    }
    unsafe extern "C" fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's promise.
        unsafe { Arm64::switch(from, to) }
    }
    // SAFETY: the caller's promise, and it keeps what a function must keep.
    unsafe { full_switch(seed, from, to, switch) }
}

/// Whether interrupts reach this CPU, as far as its own flag says.
pub fn interrupts_are_on() -> bool {
    const IRQ: u64 = 1 << 7;
    let masked: u64;
    // SAFETY: reads a flag.
    unsafe { asm!("mrs {}, daif", out(reg) masked) };
    masked & IRQ == 0
}
/// Whether the kernel can touch a program's memory by accident, right now.
pub fn kernel_is_kept_out() -> bool {
    let pan: u64;
    // SAFETY: reads a flag.
    unsafe { asm!("mrs {}, s3_0_c4_c2_3", out(reg) pan) };
    pan != 0
}

program!(
    /// Tries to read the current privilege level, then calls the kernel. At EL0 the read faults as
    /// undefined; if a forged frame entered EL1, the read succeeds and the call crashes the kernel.
    probe_privilege,
    "mrs x0, CurrentEL",
    "svc #0",
);
program!(
    /// Tries to read the debug communications channel status register (`MDCCSR_EL0`).
    probe_debug_read,
    "mrs x0, mdccsr_el0",
    "svc #0",
);
program!(
    /// Tries to write the debug communications channel transmit register (`DBGDTRTX_EL0`).
    probe_debug_write,
    "msr dbgdtrtx_el0, x0",
    "svc #0",
);
program!(
    /// Tries to read the performance monitor cycle counter (`PMCCNTR_EL0`).
    probe_pmu_read,
    "mrs x0, pmccntr_el0",
    "svc #0",
);
program!(
    /// Reads from the address in the first argument register.
    read_from_arg0,
    "ldr x1, [x0]",
    "svc #0",
);
program!(
    /// Writes to the address in the first argument register.
    write_to_arg0,
    "str x1, [x0]",
    "svc #0",
);

/// One unprivileged probe that must stop with `trap`.
pub struct Probe {
    pub name: &'static str,
    pub code: fn() -> &'static [u8],
    pub trap: Trap,
}

/// Attempts a privileged operation, used to test forged register frames.
pub fn privilege_probe() -> Probe {
    Probe {
        name: "CurrentEL",
        code: probe_privilege,
        trap: Trap::Fault(UserFault::Undefined),
    }
}

/// Restricted CPU registers that must be closed to programs.
pub fn restricted_probes() -> &'static [Probe] {
    &[
        Probe {
            name: "MDCCSR_EL0",
            code: probe_debug_read,
            trap: Trap::Fault(UserFault::Undefined),
        },
        Probe {
            name: "DBGDTRTX_EL0",
            code: probe_debug_write,
            trap: Trap::Fault(UserFault::Undefined),
        },
        Probe {
            name: "PMCCNTR_EL0",
            code: probe_pmu_read,
            trap: Trap::Fault(UserFault::Undefined),
        },
    ]
}

/// How many bytes each of the [`odd_code`]s has for itself.
pub const ODD_SLOT: usize = 8;
/// What `MRS`, `MSR`, `SYS`, `SYSL`, the hints and the barriers have in common (Arm, "System instruction class encoding
/// overview"). The other bits are the 17 that say which, and the register.
const SYSTEM: u32 = 0xd500_0000;
const SYSTEM_WHICH: usize = 1 << 17;
/// Apple's own have these numbers, which are undefined in the architecture.
const APPLE: u32 = 0x0020_0000;
const APPLE_ALL: usize = 0x2000;
/// `SVC`, `HVC`, `SMC`, `BRK`, `HLT`, `DCPS1` to `DCPS3`, and what is undefined between them.
const EXCEPTIONS: u32 = 0xd400_0000;
const EXCEPTIONS_ALL: usize = 8 * 32;
/// `HVC` with the first two would be a call to the host, if a program could make it.
const NUMBERS: [u32; 3] = [0, 1, 0xffff];
/// `ERET`, `ERETAA`, `ERETAB` and `DRPS`, then `LD64B`, `ST64B`, `ST64BV` and `ST64BV0`.
const OTHERS: [u32; 8] = [
    0xd69f_03e0,
    0xd69f_0bff,
    0xd69f_0fff,
    0xd6bf_03e0,
    0xf83f_d020,
    0xf83f_9020,
    0xf820_b020,
    0xf820_a020,
];
/// How many [`odd_code`]s there are.
pub const ODD_COUNT: usize =
    2 * SYSTEM_WHICH + APPLE_ALL + NUMBERS.len() * EXCEPTIONS_ALL + OTHERS.len();
/// One instruction that asks for something of the kernel's or of the host's, or for something that few CPUs have. A call
/// follows it. Says how long both are.
///
/// They are the whole group of system instructions, with `X0` and with `XZR`, all numbers that Apple has for its own, all
/// that raise an exception, and [`OTHERS`].
pub fn odd_code(n: usize, slot: &mut [u8; ODD_SLOT]) -> usize {
    let word = odd_word(n);
    let call = 0xd400_0001u32;
    let code = u64::from(call) << 32 | u64::from(word);
    slot.copy_from_slice(carrick_wire::bytes_of(&code));
    ODD_SLOT
}
/// Whether an [`odd_code`] is `MRS` or `MSR` with a register that no program may use. The register's number says so: `op1`
/// is 3 for all that EL0 may ever have (Arm, "op0==0b10" and "op0==0b11" in "System register encoding").
///
/// The CPU's description of itself is left out for now: the soft CPU answers a program that reads it (#4808 ends that).
pub fn odd_is_the_kernels(n: usize) -> bool {
    let word = odd_word(n);
    let field = |from: u32, bits: u32| word >> from & ((1 << bits) - 1);
    let names_a_register = word & 0xffd0_0000 == SYSTEM | 1 << 20;
    let [op1, crn, reads] = [field(16, 3), field(12, 4), field(21, 1)];
    let describes_the_cpu = word >> 19 & 1 == 1 && op1 == 0 && crn == 0 && reads == 1;
    names_a_register && op1 != 3 && !describes_the_cpu
}
fn odd_word(mut n: usize) -> u32 {
    if n < 2 * SYSTEM_WHICH {
        let register = if n & 1 == 0 { 0 } else { 31 };
        return SYSTEM | (n as u32 >> 1) << 5 | register;
    }
    n -= 2 * SYSTEM_WHICH;
    if n < APPLE_ALL {
        return APPLE + n as u32;
    }
    n -= APPLE_ALL;
    if n < NUMBERS.len() * EXCEPTIONS_ALL {
        let (which, number) = (n as u32 % 256, NUMBERS[n / EXCEPTIONS_ALL]);
        return EXCEPTIONS | (which >> 5) << 21 | number << 5 | which & 31;
    }
    OTHERS[n - NUMBERS.len() * EXCEPTIONS_ALL]
}

/// Flag bits that do not pre-empt [`privilege_probe`] with a single-step trap.
pub const PROBE_FLAGS_MASK: u64 = !0;

/// Writes a one-instruction program into `frame` that calls the kernel carrying `tag`.
///
/// # Safety
/// `frame` must be a live RAM frame that no CPU is executing from.
pub unsafe fn write_code_tag(frame: Frame, tag: u16) {
    let code = 0xd400_0001 | (u32::from(tag) << 5);
    // SAFETY: caller guarantees `frame` is live and idle.
    unsafe { Arm64::window(frame).cast::<AtomicU32>().as_ref() }.store(code, SeqCst);
}

/// Checks that `trap` and `regs` came from the program written by [`write_code_tag`].
pub fn check_code_tag(trap: Trap, _regs: &Regs, tag: u16) {
    assert_eq!(trap, Trap::Syscall { imm: tag }, "old code");
}

/// An address that belongs to the kernel, unreachable from any program.
pub const KERNEL_ADDR: u64 = 0xffff_0001_0000_0000;

/// Sets the flags register to an arbitrary forged value.
pub fn set_flags(regs: &mut Regs, flags: u64) {
    regs.flags = flags;
}
/// Any bit in `regs.flags` outside those a program may set for itself.
pub fn raised_flags(regs: &Regs) -> u64 {
    const USER_FLAGS: u64 = 0xf << 28 | 1 << 25 | 1 << 24 | 1 << 12 | 3 << 10;
    regs.flags & !USER_FLAGS
}
/// Sets the program counter to an arbitrary value (including a kernel address).
pub fn set_pc(regs: &mut Regs, pc: u64) {
    regs.pc = pc;
}
/// How many times `Arch::flush` skipped a CPU that the host had parked. The hardware tells every CPU here.
pub fn skipped_parked() -> u64 {
    0
}
/// Whether the host says that it has parked `cpu`. It never does here.
pub fn is_parked(_cpu: CpuId) -> bool {
    false
}
/// Sets the first argument register.
pub fn set_arg0(regs: &mut Regs, value: u64) {
    regs.general[0] = value;
}

program!(
    /// Reads one word in each of so many pages, each a cache line further into its page than the last. With the same
    /// place in all pages, most of the time would go to a few sets of the data cache.
    touch,
    "1:",
    "ldr w2, [x0], #64",
    "add x0, x0, #4096",
    "subs x1, x1, #1",
    "b.ne 1b",
    "svc #0",
);
/// How far `touch` goes with each step.
const STEP: usize = PAGE + 64;
/// Makes [`touch`] read `pages` pages from `at` on. All of [`room_to_touch`] must be there.
pub fn set_touch(regs: &mut Regs, at: UserVa, Pages(pages): Pages) {
    (regs.general[0], regs.general[1]) = (at.get(), pages as u64);
}
/// The pages that [`touch`] reaches into. It leaves a few of them out.
pub fn room_to_touch(Pages(pages): Pages) -> Pages {
    Pages((pages * STEP).div_ceil(PAGE))
}
