//! What an arm64 program hears when it wants to know what its CPU can do.
//!
//! It can look into the auxiliary vector. Or it reads the CPU's ID registers. Only a kernel may do that, so the CPU stops the
//! program, and Linux answers in the CPU's place. Here both answers come from one list, [`SHOWN`]. So they can't differ, and
//! no host has a word in it.
//!
//! Which registers Linux answers, and with what, is from real Linux 7.0 on a Neoverse N2. `tests/arm64_cpu.rs` asks it again
//! on each pull request.
use crate::{CpuCan, Word};
use carrick_arch::IdRegister;
use carrick_wire::{
    arm64::{ADV_SIMD, AES, ATOMIC, CRC32, FP, Field, SHA1, SHA2, SHOWN},
    wrong,
};

/// Linux answers for the CPU at all.
const CPUID: u64 = 1 << 11;
/// Other bits of `AT_HWCAP`, and what the CPU must have for each. FreeBSD has the same numbers, on purpose
/// (`sys/arm64/include/elf.h`, BSD-2-Clause).
const BITS: [(u32, Field, u64); 8] = [
    (0, FP, 0),
    (1, ADV_SIMD, 0),
    (3, AES, 1),
    (4, AES, 2),
    (5, SHA1, 1),
    (6, SHA2, 1),
    (7, CRC32, 1),
    (8, ATOMIC, 2),
];
/// What the auxiliary vector says. Nothing that we show has a bit in the second word.
pub fn arm64_can() -> CpuCan {
    let is_shown = |field: &Field, level| {
        let value = arm64_id(IdRegister(field.register));
        value.is_some_and(|value| field.has(value, level))
            && !(*field == CRC32 && wrong!(TheVectorForgetsOne))
    };
    let shown = BITS
        .iter()
        .filter(|(_, field, level)| is_shown(field, *level));
    let bits = shown.fold(CPUID, |bits, (bit, ..)| bits | 1 << bit);
    CpuCan {
        first: Some(Word(bits)),
        second: Some(Word::ZERO),
    }
}

/// What a program reads there. `None` if Linux doesn't answer, and then it's an instruction that the program may not use.
///
/// Bare: what goes into a register.
pub fn arm64_id(from: IdRegister) -> Option<u64> {
    let own = match from.0 {
        // `MIDR_EL1`, who made the CPU. Nobody did: 0 is reserved for software. The rest says that the ID registers have it all.
        0xc000 => 0xf_0000,
        // `MPIDR_EL1`, which CPU this is. Only the bit that is always set.
        0xc005 => 1 << 31,
        // `REVIDR_EL1`.
        0xc006 => 0,
        // `ID_AA64PFR0_EL1`: programs and the kernel are 64-bit.
        0xc020 => 0x11,
        // `ID_AA64DFR0_EL1`: the first version of the debugger's registers, which every CPU has.
        0xc028 => 6,
        // `ID_AA64MMFR0_EL1`: none of the three sizes of pages is there. A program can't use this, so Linux hides it.
        0xc038 => 0x111_ff00_0000,
        // All others of the ID registers. Many have no name yet, and those of 32-bit programs are empty too.
        0xc010..=0xc03f => 0,
        _ if wrong!(EveryIdRegisterAnswers) => 0,
        _ => return None,
    };
    let here = SHOWN.iter().filter(|one| one.field.register == from.0);
    Some(here.fold(own, |value, one| value | one.level << one.field.shift))
}
