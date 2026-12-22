//! Machine code for `carrick-bare`'s tests, and what it should do. Every CPU leaf has a module
//! like this with the same names, so that the tests name no CPU.
use crate::{Arm64, Regs};
use carrick_arch::Trap;
use core::arch::global_asm;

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
