//! Machine code for `carrick-bare`'s tests, and what it should do. Every CPU leaf has a module
//! like this with the same names, so that the tests name no CPU.
use crate::{Extra, Regs, X86};
use carrick_arch::{Arch, CpuId, SavedSp, Trap, VaRange};
use core::arch::{asm, global_asm};

/// The kernel that the tests stand in for.
pub type Cpu = X86;

macro_rules! program {
    ($(#[$doc:meta])* $name:ident, $($line:literal),+ $(,)?) => {
        global_asm!(
            ".pushsection .rodata.programs, \"a\"",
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

/// All of them, in the order of [`Regs`].
fn all(regs: &mut Regs) -> [&mut u64; 18] {
    [
        &mut regs.rax,
        &mut regs.rcx,
        &mut regs.rdx,
        &mut regs.rbx,
        &mut regs.rbp,
        &mut regs.rsi,
        &mut regs.rdi,
        &mut regs.r8,
        &mut regs.r9,
        &mut regs.r10,
        &mut regs.r11,
        &mut regs.r12,
        &mut regs.r13,
        &mut regs.r14,
        &mut regs.r15,
        &mut regs.rsp,
        &mut regs.rip,
        &mut regs.rflags,
    ]
}

program!(
    /// Adds a different number to each register, and goes on to what comes after it. Run it many
    /// times over, and any register that is lost on the way, at any moment, comes out wrong. LEA
    /// leaves the flags as they were.
    count,
    "lea rax, [rax + 1]",
    "lea rcx, [rcx + 2]",
    "lea rdx, [rdx + 3]",
    "lea rbx, [rbx + 4]",
    "lea rbp, [rbp + 5]",
    "lea rsi, [rsi + 6]",
    "lea rdi, [rdi + 7]",
    "lea r8, [r8 + 8]",
    "lea r9, [r9 + 9]",
    "lea r10, [r10 + 10]",
    "lea r11, [r11 + 11]",
    "lea r12, [r12 + 12]",
    "lea r13, [r13 + 13]",
    "lea r14, [r14 + 14]",
    "lea r15, [r15 + 15]",
    "lea rsp, [rsp + 16]",
);
/// What [`count`] does when it runs `times` over.
pub fn counted(regs: &mut Regs, times: u64) {
    for (register, n) in all(regs).into_iter().zip(1..=16) {
        *register = register.wrapping_add(times * n);
    }
    regs.rip += times * count().len() as u64;
}

const CARRY: u64 = 1;
const PARITY: u64 = 1 << 2;
const CARRY_4: u64 = 1 << 4;
const ZERO: u64 = 1 << 6;
const SIGN: u64 = 1 << 7;
const DIRECTION: u64 = 1 << 10;
const OVERFLOW: u64 = 1 << 11;
const ID: u64 = 1 << 21;
program!(
    /// Adds each flag that a branch can see to a register of its own, sets them all anew, and calls
    /// the kernel.
    call,
    "jnc 1f; lea rax, [rax + 1]; 1:",
    "jnp 1f; lea rcx, [rcx + 1]; 1:",
    "jnz 1f; lea rdx, [rdx + 1]; 1:",
    "jns 1f; lea rbx, [rbx + 1]; 1:",
    "jno 1f; lea rbp, [rbp + 1]; 1:",
    "cmp rsi, 0",
    "syscall",
);
/// What [`call`] does.
pub fn called(regs: &mut Regs) -> Trap {
    let seen = [CARRY, PARITY, ZERO, SIGN, OVERFLOW];
    let before = regs.rflags;
    for (register, flag) in all(regs).into_iter().zip(seen) {
        *register = register.wrapping_add((before & flag != 0) as u64);
    }
    regs.rflags &= !(CARRY | PARITY | CARRY_4 | ZERO | SIGN | OVERFLOW);
    let result = regs.rsi;
    let set = [
        (PARITY, (result as u8).count_ones().is_multiple_of(2)),
        (ZERO, result == 0),
        (SIGN, result >> 63 == 1),
    ];
    for (flag, _) in set.into_iter().filter(|(_, set)| *set) {
        regs.rflags |= flag;
    }
    regs.rip += call().len() as u64;
    // The instruction itself leaves these two behind, with interrupts on and the bit that is always
    // set.
    (regs.rcx, regs.r11) = (regs.rip, regs.rflags | 0x202);
    Trap::Syscall { imm: 0 }
}

/// Gives every register but the program counter a value that a program could have left there.
pub fn fill(regs: &mut Regs, mut value: impl FnMut() -> u64) {
    let rip = regs.rip;
    for register in all(regs) {
        *register = value();
    }
    regs.rip = rip;
    regs.rflags &= CARRY | PARITY | CARRY_4 | ZERO | SIGN | DIRECTION | OVERFLOW | ID;
}

/// The first register that differs, by its place in [`Regs`]. With what it has, and what it should
/// have.
pub fn first_difference(is: &Regs, want: &Regs) -> Option<(usize, u64, u64)> {
    let (mut is, mut want) = (is.clone(), want.clone());
    let mut pairs = all(&mut is).into_iter().zip(all(&mut want)).enumerate();
    pairs.find_map(|(n, (is, want))| (is != want).then_some((n, *is, *want)))
}

/// Gives the state that is saved only at a switch a value that a program could have left there.
pub fn fill_extra(extra: &mut Extra, mut value: impl FnMut() -> u64) {
    // The CPU says itself which control bits it has.
    X86::save_extra(extra);
    let mut state = *extra.vectors();
    let mut put = |at: usize, bytes: &[u8]| state[at..at + bytes.len()].copy_from_slice(bytes);
    // How x87 rounds, all its registers in use, and which is the first.
    let round = value();
    put(0, &(0x37f | round as u16 & 0xc00).to_le_bytes());
    put(2, &((round >> 16) as u16 & 0x3800).to_le_bytes());
    put(4, &[0xff]);
    // How the vector unit rounds, what it does with tiny numbers, and what has happened.
    put(24, &(0x1f80 | (round >> 32) as u16 & 0xe07f).to_le_bytes());
    // x87's registers, of ten bytes each.
    for n in 0..8 {
        put(32 + 16 * n, &value().to_le_bytes());
        put(40 + 16 * n, &(value() as u16).to_le_bytes());
    }
    // The lower halves of the vector registers, and the upper.
    for at in (160..416).chain(576..832).step_by(8) {
        put(at, &value().to_le_bytes());
    }
    put(512, &[Extra::PARTS]);
    extra.set_vectors(&state);
    (extra.fs_base, extra.gs_base) = (value() >> 17, value() >> 17);
}

global_asm!(
    ".pushsection .text",
    ".global full_switch",
    "full_switch:",
    "push rbx; push rbp; push r12; push r13; push r14; push r15",
    "push rdi",
    "lea rbx, [rdi + 1]",
    "lea rbp, [rdi + 2]",
    "lea r12, [rdi + 3]",
    "lea r13, [rdi + 4]",
    "lea r14, [rdi + 5]",
    "lea r15, [rdi + 6]",
    "mov rdi, rsi",
    "mov rsi, rdx",
    "call rcx",
    "pop rdi",
    "xor eax, eax",
    ".irp register, rbx, rbp, r12, r13, r14, r15",
    "inc rdi",
    "cmp \\register, rdi",
    "je 1f",
    "inc eax",
    "1:",
    ".endr",
    "pop r15; pop r14; pop r13; pop r12; pop rbp; pop rbx",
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
        unsafe { X86::switch(from, to) }
    }
    // SAFETY: the caller's promise, and it keeps what a function must keep.
    unsafe { full_switch(seed, from, to, switch) }
}

/// Whether the kernel can touch a program's memory by accident, right now.
pub fn kernel_is_kept_out() -> bool {
    const ALLOWED: u64 = 1 << 18;
    let flags: u64;
    // SAFETY: reads the flags.
    unsafe { asm!("pushfq; pop {}", out(reg) flags, options(nomem, preserves_flags)) };
    flags & ALLOWED == 0
}

program!(
    /// Reads `published` (at `[rsi]`), orders the load with `lfence`, then reads `[rdi]` (the page
    /// under test). Counts any read smaller than `published` at `[rsi + 8]` (late) and every read
    /// at `[rsi + 16]`. Stops when `[rsi + 24]` becomes non-zero.
    flush_reader,
    "1:",
    "mov rax, [rsi]",
    "lfence",
    "mov rcx, [rdi]",
    "cmp rcx, rax",
    "jae 2f",
    "lock inc qword ptr [rsi + 8]",
    "2:",
    "lock inc qword ptr [rsi + 16]",
    "cmp qword ptr [rsi + 24], 0",
    "je 1b",
    "syscall",
);

/// Whether the hypervisor reports parked CPUs and flushes them when asked.
pub fn host_flushes_parked() -> bool {
    crate::cpu::spaces::host_helps()
}
/// Whether the hypervisor currently reports `cpu` as parked.
pub fn is_parked(cpu: CpuId) -> bool {
    crate::cpu::spaces::is_parked(cpu)
}
/// How many times `Arch::flush` skipped a parked CPU by asking the hypervisor.
pub fn skipped_parked() -> u64 {
    crate::cpu::spaces::skipped_parked()
}
/// Drops only this CPU's translation for `range` (for the control row).
pub fn flush_local_only(range: VaRange) {
    crate::cpu::spaces::flush_local_only(range);
}
