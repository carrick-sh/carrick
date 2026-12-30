//! What a kernel file for this CPU says about itself.
use crate::{CODE_BLOCKS, RAM};
use carrick_wire::{
    ElfNote, KernelNote, PROTOCOL, PersonalityName, RegisterValue, x86::register::*,
};

/// What the first instruction expects: 64-bit mode, with the tables in `map.s`.
const REGISTERS: [(u32, u64); 4] = [
    // Paging, which also holds the kernel to read-only pages, and x87 as every program knows it. If
    // a program asks for it with a flag, its odd addresses are mistakes (bit 18).
    (
        CR0,
        1 << 31 | 1 << 18 | 1 << 16 | 1 << 5 | 1 << 4 | 1 << 1 | 1,
    ),
    (CR3, RAM + CODE_BLOCKS * (2 << 20)), // `kernel.ld` puts it at the first byte after the code
    // The kernel can neither run programs' pages nor touch them by accident. Programs may use the
    // vector registers and set their own FS and GS bases. The kernel's own pages stay cached when
    // the space changes.
    (
        CR4,
        1 << 21 | 1 << 20 | 1 << 18 | 1 << 16 | 1 << 10 | 1 << 9 | 1 << 7 | 1 << 5,
    ),
    // Pages that can't be executed, 64-bit mode, and the SYSCALL instruction.
    (EFER, 1 << 11 | 1 << 10 | 1 << 8 | 1),
];

/// The note for a kernel file with these personalities.
pub const fn note(personalities: [PersonalityName; 4]) -> ElfNote {
    const UNUSED: RegisterValue = RegisterValue {
        register: 0,
        _pad: 0,
        value: 0,
    };
    let mut registers = [UNUSED; 12];
    let mut i = 0;
    while i < REGISTERS.len() {
        (registers[i].register, registers[i].value) = REGISTERS[i];
        i += 1;
    }
    ElfNote::new(KernelNote {
        protocol: PROTOCOL,
        machine: 62, // x86-64, in the ELF header's numbers
        personalities,
        registers,
    })
}
