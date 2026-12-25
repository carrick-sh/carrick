//! Machine code for `carrick-bare`'s tests, and what it should do. Every CPU leaf has a module
//! like this with the same names, so that the tests name no CPU.
use crate::{Extra, Regs, X86, regs::USER_FLAGS};
use carrick_arch::{Arch, CpuId, Frame, PAGE, Pages, SavedSp, Trap, UserFault, UserVa, VaRange};
use carrick_wire::x86::{DOORBELL_PORT, HALT_PORT};
use core::{
    arch::{asm, global_asm},
    sync::atomic::{AtomicU64, Ordering::*},
};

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
    // How x87 rounds, all its registers in use, and which is the first.
    let round = value();
    state.fcw = 0x37f | round as u16 & 0xc00;
    state.fsw = (round >> 16) as u16 & 0x3800;
    state.ftw = 0xff;
    // How the vector unit rounds, what it does with tiny numbers, and what has happened.
    state.mxcsr = u32::from(0x1f80u16 | (round >> 32) as u16 & 0xe07f);
    // x87's registers, of ten bytes each.
    for reg in &mut state.st {
        reg.mantissa = value();
        reg.exponent_sign = value() as u16;
    }
    // The lower halves of the vector registers, and the upper.
    for reg in &mut state.xmm {
        *reg = [value(), value()];
    }
    for reg in &mut state.ymm_hi {
        *reg = [value(), value()];
    }
    state.xstate_bv = u64::from(Extra::PARTS);
    extra.set_vectors(&state);
    (extra.fs_base, extra.gs_base) = (value() >> 17, value() >> 17);
    const SELECTORS: [u16; 4] = [0, 0x28, 0x2b, 0x33];
    extra.ds = SELECTORS[(value() & 3) as usize];
    extra.es = SELECTORS[(value() & 3) as usize];
    extra.fs = SELECTORS[(value() & 3) as usize];
    extra.gs = SELECTORS[(value() & 3) as usize];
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

/// All ways in which this kernel may clear frames.
pub const WAYS_TO_CLEAR: &[unsafe fn(Frame, Pages)] = &[X86::clear];

/// Whether interrupts reach this CPU, as far as its own flag says.
pub fn interrupts_are_on() -> bool {
    const INTERRUPTS: u64 = 1 << 9;
    let flags: u64;
    // SAFETY: reads RFLAGS.
    unsafe { asm!("pushfq; pop {}", out(reg) flags) };
    flags & INTERRUPTS != 0
}
/// Whether the kernel can touch a program's memory by accident, whether `DF` is clear, whether
/// `SYSCALL` clears what it must, and whether SMEP and SMAP are both enabled in `CR4` (Intel SDM
/// Vol. 3A §2.5; AMD64 APM Vol. 2 §3.1.3).
pub fn kernel_is_kept_out() -> bool {
    const DIRECTION: u64 = 1 << 10;
    const ALLOWED: u64 = 1 << 18;
    const SMEP: u64 = 1 << 20;
    const SMAP: u64 = 1 << 21;
    // What `SYSCALL` clears on the way in (`IA32_FMASK`). Without bit 9 (`IF`), an interrupt could
    // arrive while `RSP` still points at the program's stack.
    const SYSCALL_MASK: u32 = 0xc000_0084;
    const CLEARED: u32 = USER_FLAGS as u32 | 1 << 9;
    let (flags, cr4): (u64, u64);
    let cleared: u32;
    // SAFETY: reads RFLAGS, CR4, and `IA32_FMASK` in ring 0.
    unsafe {
        asm!(
            "pushfq; pop {flags}; mov {cr4}, cr4",
            flags = out(reg) flags,
            cr4 = out(reg) cr4,
            options(nomem, preserves_flags),
        );
        asm!(
            "rdmsr",
            in("ecx") SYSCALL_MASK,
            out("eax") cleared,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    flags & (ALLOWED | DIRECTION) == 0
        && cr4 & (SMEP | SMAP) == SMEP | SMAP
        && cleared & CLEARED == CLEARED
}

/// One user-mode instruction probe and the trap it must raise.
pub struct Probe {
    pub name: &'static str,
    pub code: fn() -> &'static [u8],
    pub trap: Trap,
}

program!(probe_cli, "cli", "ud2");
program!(probe_hlt, "hlt", "ud2");
program!(probe_in_port, "in al, 0x80", "ud2");
program!(probe_out_port, "out 0x80, al", "ud2");
program!(probe_cr0_read, "mov rax, cr0", "ud2");
program!(probe_cr3_read, "mov rax, cr3", "ud2");
program!(probe_dr0_read, "mov rax, dr0", "ud2");
program!(probe_dr0_write, "mov dr0, rax", "ud2");
program!(probe_rdpmc, "xor ecx, ecx", "rdpmc", "ud2");
program!(probe_rdmsr, "mov ecx, 0x1b", "rdmsr", "ud2");
program!(probe_wrmsr, "mov ecx, 0xc0000082", "wrmsr", "ud2");
program!(probe_invd, "invd", "ud2");
program!(probe_wbinvd, "wbinvd", "ud2");
program!(probe_lgdt, "lgdt [rsp]", "ud2");
program!(probe_lidt, "lidt [rsp]", "ud2");
program!(probe_lldt, "xor eax, eax", "lldt ax", "ud2");
program!(probe_ltr, "xor eax, eax", "ltr ax", "ud2");
program!(read_from_arg0, "mov eax, [rdi]", "syscall");
program!(write_to_arg0, "mov dword ptr [rdi], 0", "syscall");

/// An instruction that would reveal or modify privileged state if privilege were raised.
pub fn privilege_probe() -> Probe {
    Probe {
        name: "cli",
        code: probe_cli,
        trap: Trap::Fault(UserFault::GeneralProtection),
    }
}

/// Restricted CPU instructions, ports, and registers that must trap in ring 3.
pub fn restricted_probes() -> &'static [Probe] {
    const GP: Trap = Trap::Fault(UserFault::GeneralProtection);
    &[
        Probe {
            name: "hlt",
            code: probe_hlt,
            trap: GP,
        },
        Probe {
            name: "in al, 0x80",
            code: probe_in_port,
            trap: GP,
        },
        Probe {
            name: "out 0x80, al",
            code: probe_out_port,
            trap: GP,
        },
        Probe {
            name: "mov rax, cr0",
            code: probe_cr0_read,
            trap: GP,
        },
        Probe {
            name: "mov rax, cr3",
            code: probe_cr3_read,
            trap: GP,
        },
        Probe {
            name: "mov rax, dr0",
            code: probe_dr0_read,
            trap: GP,
        },
        Probe {
            name: "mov dr0, rax",
            code: probe_dr0_write,
            trap: GP,
        },
        Probe {
            name: "rdpmc",
            code: probe_rdpmc,
            trap: GP,
        },
        Probe {
            name: "rdmsr",
            code: probe_rdmsr,
            trap: GP,
        },
        Probe {
            name: "wrmsr",
            code: probe_wrmsr,
            trap: GP,
        },
        Probe {
            name: "invd",
            code: probe_invd,
            trap: GP,
        },
        Probe {
            name: "wbinvd",
            code: probe_wbinvd,
            trap: GP,
        },
        Probe {
            name: "lgdt",
            code: probe_lgdt,
            trap: GP,
        },
        Probe {
            name: "lidt",
            code: probe_lidt,
            trap: GP,
        },
        Probe {
            name: "lldt",
            code: probe_lldt,
            trap: GP,
        },
        Probe {
            name: "ltr",
            code: probe_ltr,
            trap: GP,
        },
    ]
}

program!(
    /// Asks its CPU whether it has UMIP. Bit 2 of `eax` says so, because `syscall` needs `rcx` for itself.
    ask_umip,
    "mov eax, 7",
    "xor ecx, ecx",
    "cpuid",
    "mov eax, ecx",
    "syscall",
);
program!(ask_sgdt, "sgdt [rdi]", "syscall");
program!(ask_sidt, "sidt [rdi]", "syscall");
program!(ask_sldt, "sldt word ptr [rdi]", "syscall");
program!(ask_sldt_register, "sldt eax", "syscall");
program!(ask_str, "str word ptr [rdi]", "syscall");
program!(ask_str_register, "str eax", "syscall");
program!(ask_smsw, "smsw word ptr [rdi]", "syscall");
program!(ask_smsw_register, "smsw eax", "syscall");
/// A program that asks for something of the kernel's, and leaves the answer at `[rdi]` or in `eax`.
pub struct Question {
    pub name: &'static str,
    pub code: fn() -> &'static [u8],
}
/// All that UMIP forbids (Intel SDM Vol. 3A, 2.5), in every form that the instructions have.
pub const TABLE_QUESTIONS: [Question; 8] = {
    const fn ask(name: &'static str, code: fn() -> &'static [u8]) -> Question {
        Question { name, code }
    }
    [
        ask("sgdt", ask_sgdt),
        ask("sidt", ask_sidt),
        ask("sldt", ask_sldt),
        ask("sldt into a register", ask_sldt_register),
        ask("str", ask_str),
        ask("str into a register", ask_str_register),
        ask("smsw", ask_smsw),
        ask("smsw into a register", ask_smsw_register),
    ]
};

/// How many bytes each of the [`odd_code`]s has for itself.
pub const ODD_SLOT: usize = 32;
macro_rules! odd {
    ($($instruction:literal,)+) => {
        /// How many [`odd_code`]s there are.
        pub const ODD_COUNT: usize = [$($instruction),+].len();
        global_asm!(
            ".pushsection .rodata.programs, \"a\"",
            ".balign 32",
            ".global odd_programs",
            "odd_programs:",
            $($instruction, "syscall", ".balign 32, 0xcc",)+
            ".popsection",
        );
    };
}
// Those for machines in machines, by Intel and by AMD. Then those that wait, the kernel's own, what a program may have
// if its CPU has it, the kernel's two calls to the host, and locked accesses: two across two lines, one into a page that
// isn't there, and one of 16 bytes. The assembler doesn't know those that are only bytes:
// `VMFUNC`, `VMRUN`, `VMLOAD`, `VMSAVE`, `STGI`, `CLGI`, `SKINIT`, `INVLPGA`, `VMGEXIT`, `MONITORX`, `MWAITX`, `RDPRU`,
// `CLZERO`, `PSMASH`, `PVALIDATE`, `RMPADJUST`, `RMPUPDATE`, `INVLPGB`, `TLBSYNC`, `MCOMMIT`, `INT1`, `UD0` and `UD1`.
odd! {
    "vmcall",
    "vmmcall",
    ".byte 0x0f, 0x01, 0xd4",
    "vmlaunch",
    "vmresume",
    "vmxoff",
    "vmxon [rdi]",
    "vmclear [rdi]",
    "vmptrld [rdi]",
    "vmptrst [rdi]",
    "vmread rax, rcx",
    "vmwrite rax, rcx",
    "invept rax, [rdi]",
    "invvpid rax, [rdi]",
    ".byte 0x0f, 0x01, 0xd8",
    ".byte 0x0f, 0x01, 0xda",
    ".byte 0x0f, 0x01, 0xdb",
    ".byte 0x0f, 0x01, 0xdc",
    ".byte 0x0f, 0x01, 0xdd",
    ".byte 0x0f, 0x01, 0xde",
    ".byte 0x0f, 0x01, 0xdf",
    ".byte 0xf3, 0x0f, 0x01, 0xd9",
    "monitor",
    "mwait",
    ".byte 0x0f, 0x01, 0xfa",
    ".byte 0x0f, 0x01, 0xfb",
    "umonitor rdi",
    "umwait edi",
    "tpause edi",
    "sgdt [rdi]",
    "sidt [rdi]",
    "sldt eax",
    "str eax",
    "smsw eax",
    "lmsw ax",
    "clts",
    "sti",
    "stac",
    "clac",
    "swapgs",
    "sysretq",
    "sysexitq",
    "sysenter",
    "iretq",
    "rsm",
    "invlpg [rdi]",
    "invpcid rax, [rdi]",
    "mov rax, cr2",
    "mov rax, cr8",
    "mov cr8, rax",
    "mov rax, dr7",
    "xgetbv",
    "xsetbv",
    "cpuid",
    "rdtsc",
    "rdtscp",
    "rdpid rax",
    "rdrand rax",
    "rdseed rax",
    ".byte 0x0f, 0x01, 0xfd",
    "rdfsbase rax",
    "wrfsbase rax",
    "rdgsbase rax",
    "wrgsbase rax",
    "rdpkru",
    "wrpkru",
    "xsave [rdi]",
    "xrstor [rdi]",
    "xsaves [rdi]",
    "xrstors [rdi]",
    "wbnoinvd",
    "clflush [rdi]",
    "clflushopt [rdi]",
    "clwb [rdi]",
    "cldemote [rdi]",
    ".byte 0x0f, 0x01, 0xfc",
    "encls",
    "enclu",
    "enclv",
    "pconfig",
    "getsec",
    ".byte 0xf3, 0x0f, 0x01, 0xff",
    ".byte 0xf2, 0x0f, 0x01, 0xff",
    ".byte 0xf3, 0x0f, 0x01, 0xfe",
    ".byte 0xf2, 0x0f, 0x01, 0xfe",
    ".byte 0x0f, 0x01, 0xfe",
    ".byte 0x0f, 0x01, 0xff",
    ".byte 0xf3, 0x0f, 0x01, 0xfa",
    "xtest",
    "xabort 0",
    "serialize",
    "hreset 0",
    "ptwrite eax",
    "clui",
    "stui",
    "testui",
    "uiret",
    "senduipi rax",
    "rdsspq rax",
    "incsspq rax",
    "setssbsy",
    "movdir64b rax, [rdi]",
    "enqcmd rax, [rdi]",
    "lar eax, ax",
    "lsl eax, ax",
    "verr ax",
    "int3",
    ".byte 0xf1",
    ".byte 0x0f, 0xff, 0xc0",
    ".byte 0x0f, 0xb9, 0xc0",
    "ud2",
    "int 0x80",
    "int 0x02",
    "int 0x0e",
    "int 0x20",
    "insb",
    "outsb",
    "lock inc dword ptr [rdi + 62]",
    "xchg dword ptr [rdi + 62], eax",
    "lock inc dword ptr [rdi + 4094]",
    "lock cmpxchg16b [rdi + 48]",
    "out 0x10, al",
    "out 0x14, eax",
}
const _: () = assert!(DOORBELL_PORT == 0x10 && HALT_PORT == 0x14);
/// One instruction that asks for something of the kernel's or of the host's, or for something that few CPUs have. A call
/// follows it. Says how long both are.
pub fn odd_code(n: usize, slot: &mut [u8; ODD_SLOT]) -> usize {
    unsafe extern "C" {
        #[link_name = "odd_programs"]
        static ALL: [[u8; ODD_SLOT]; ODD_COUNT];
    }
    // SAFETY: the assembler's bytes, which nothing changes. It leaves so many for each.
    *slot = unsafe { ALL }[n];
    let filler = slot.iter().rev().take_while(|byte| **byte == 0xcc).count();
    ODD_SLOT - filler
}
/// Whether an [`odd_code`] has to be a fault. Nobody says so for this list: [`restricted_probes`] has some that do.
pub fn odd_is_the_kernels(_n: usize) -> bool {
    false
}

/// Flag bits that do not pre-empt [`privilege_probe`] with a single-step trap (`RFLAGS.TF`).
pub const PROBE_FLAGS_MASK: u64 = !(1 << 8);

/// Writes a small program into `frame` that places `tag` in `edi` and invokes `syscall`.
///
/// # Safety
/// `frame` must be a live RAM frame that no CPU is executing from.
pub unsafe fn write_code_tag(frame: Frame, tag: u16) {
    // From the lowest byte: mov edi, imm32 (0xbf and the four bytes of `tag`); syscall; nop
    let code = 0x9005_0f00_0000_00bf | u64::from(tag) << 8;
    // SAFETY: caller guarantees `frame` is live and idle.
    unsafe { X86::window(frame).cast::<AtomicU64>().as_ref() }.store(code, SeqCst);
}

/// Checks that `trap` and `regs` came from the program written by [`write_code_tag`].
pub fn check_code_tag(trap: Trap, regs: &Regs, tag: u16) {
    assert_eq!(trap, Trap::Syscall { imm: 0 }, "unexpected trap");
    assert_eq!(regs.rdi, u64::from(tag), "old code");
}

/// An address that belongs to the kernel, unreachable from any program.
pub const KERNEL_ADDR: u64 = 0xffff_8001_0000_0000;

/// Sets `rflags` to an arbitrary forged value.
pub fn set_flags(regs: &mut Regs, flags: u64) {
    regs.rflags = flags;
}
/// Any bit in `regs.rflags` outside those a program may set for itself.
pub fn raised_flags(regs: &Regs) -> u64 {
    regs.rflags & !USER_FLAGS
}
/// Sets the program counter to an arbitrary value (including a kernel address).
pub fn set_pc(regs: &mut Regs, pc: u64) {
    regs.rip = pc;
}
/// Sets the first argument register.
pub fn set_arg0(regs: &mut Regs, value: u64) {
    regs.rdi = value;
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
/// The hypervisor's steal-time update counter for `cpu` (changes when the host reschedules it).
pub fn steal_version(cpu: CpuId) -> u32 {
    crate::cpu::spaces::steal_version(cpu)
}
/// How many times `Arch::flush` skipped a parked CPU by asking the hypervisor.
pub fn skipped_parked() -> u64 {
    crate::cpu::spaces::skipped_parked()
}
/// Interrupts these CPUs as a flush does, one bit for each, but even those that are parked. Returns what
/// [`flushes_done`] says there afterwards. No table changes.
pub fn ask_for_flush(cpus: u64) -> u64 {
    crate::cpu::spaces::ask_for_flush(cpus)
}
/// The number of the last flush that this CPU has done.
pub fn flushes_done() -> u64 {
    crate::cpu::spaces::flushes_done()
}
/// Whether this CPU has said which table it has, so that a flush of the stacks asks it too.
pub fn has_a_table() -> bool {
    crate::cpu::spaces::has_a_table()
}
/// Drops only this CPU's translation for `range` (for the control row).
pub fn flush_local_only(range: VaRange) {
    crate::cpu::spaces::flush_local_only(range);
}
/// Runs `f` with local interrupts masked, then restores them (tests that `Flush::wait` waits out
/// a masked stretch without poisoning memory early).
pub fn with_interrupts_masked<R>(f: impl FnOnce() -> R) -> R {
    // SAFETY: only used in the bare guest test on a short bounded closure.
    unsafe { asm!("cli", options(nostack)) };
    let out = f();
    // SAFETY: restores interrupts after the closure finishes.
    unsafe { asm!("sti; nop", options(nostack)) };
    out
}

program!(
    /// Reads one word in each of so many pages, each a cache line further into its page than the last. With the same
    /// place in all pages, most of the time would go to a few sets of the data cache.
    touch,
    "1:",
    "mov eax, [rdi]",
    "add rdi, 4160",
    "dec rsi",
    "jnz 1b",
    "syscall",
);
/// How far `touch` goes with each step.
const STEP: usize = PAGE + 64;
/// Makes [`touch`] read `pages` pages from `at` on. All of [`room_to_touch`] must be there.
pub fn set_touch(regs: &mut Regs, at: UserVa, Pages(pages): Pages) {
    (regs.rdi, regs.rsi) = (at.get(), pages as u64);
}
/// The pages that [`touch`] reaches into. It leaves a few of them out.
pub fn room_to_touch(Pages(pages): Pages) -> Pages {
    Pages((pages * STEP).div_ceil(PAGE))
}
