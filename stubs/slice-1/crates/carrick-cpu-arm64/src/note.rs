//! What a kernel file for this CPU says about itself.
use crate::{CODE_BLOCKS, RAM};
use carrick_wire::{ElfNote, KernelNote, PROTOCOL, PersonalityName, RegisterValue, arm64::*};

/// What the first instruction expects: translation and caches on, with the tables in `map.s`.
const REGISTERS: [(u32, u64); 5] = [
    // The first kind of memory is cached, the second is a device.
    (MAIR_EL1, 0x00ff),
    // 47 bits for programs, who may keep tags in the top byte. 48 for the kernel, which is the same
    // four levels. Tables are read through the caches. 36 physical bits to start with.
    (
        TCR_EL1,
        1 << 37 | 1 << 32 | 0xb510 << 16 | 0x3500 | (64 - 47),
    ),
    (TTBR0_EL1, FIRST_TABLE),
    (TTBR1_EL1, FIRST_TABLE),
    // Translation, both caches, and stacks that must be aligned. Programs may clean caches, clear
    // memory by the line, read the cache's shape, and wait for an event or an interrupt. Entering
    // the kernel takes away its right to programs' memory.
    (
        SCTLR_EL1,
        1 << 29
            | 1 << 28
            | 1 << 26
            | 1 << 22
            | 1 << 20
            | 1 << 18
            | 1 << 16
            | 1 << 15
            | 1 << 14
            | 1 << 12
            | 1 << 11
            | 1 << 8 // SED: reserved as 1 without AArch32 EL0 (Arm `SCTLR_EL1`)
            | 1 << 7 // ITD: reserved as 1 without AArch32 EL0 (Arm `SCTLR_EL1`)
            | 1 << 4
            | 1 << 3
            | 1 << 2
            | 1,
    ),
];
/// `kernel.ld` puts it at the first byte after the code.
const FIRST_TABLE: u64 = RAM + CODE_BLOCKS * (2 << 20);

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
        machine: 183, // arm64, in the ELF header's numbers
        personalities,
        registers,
    })
}
