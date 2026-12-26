//! What this CPU says of itself. The host's own CPU has no word in it.
use crate::SystemRegister;
use crate::state::SystemValue;
use carrick_wire::{
    arm64::{SAYS_WHICH, SHOWN},
    wrong,
};

/// Whether only the kernel may read this register, and the CPU tells it which one a program wanted. They are the ones where
/// a CPU describes itself: DDI 0601, `ID_AA64MMFR2_EL1.IDS`. A program reads two of them without the kernel, `CTR_EL0` and
/// `DCZID_EL0`.
pub(crate) fn asks_the_kernel(r: SystemRegister) -> bool {
    let describes = r.op0 == 3 && matches!(r.op1, 0 | 1 | 3) && r.crn == 0 && r.crm < 8;
    describes && !matches!((r.op1, r.crm, r.op2), (3, 0, 1 | 7)) && !wrong!(NobodyAsksTheKernel)
}

/// Physical address width advertised in `ID_AA64MMFR0_EL1.PARange` (`0b0010` = 40 bits).
pub(crate) const PA_BITS: u32 = 40;

/// What the kernel reads there. All that a program is told of is in it, because both come from one list. `None` if we don't
/// have the register, and for `MPIDR_EL1`, where each CPU has its own.
pub(crate) fn read_id(r: SystemRegister) -> Option<SystemValue> {
    if (r.op0, r.op1, r.crn) != (3, 0, 0) {
        return None;
    }
    let own = match (r.crm, r.op2) {
        // Programs and the kernel are 64-bit.
        (4, 0) => 0x11,
        // The debugger's registers of the first version, which every CPU has. None of them does anything here.
        (5, 0) => 0x10_1006,
        // 40 bits of physical address, 16 bits of address-space id, and pages of 4 KiB only.
        (7, 0) => 0x0f00_0022,
        // PAN, with `AT S1E1RP` and `AT S1E1WP`.
        (7, 1) => 2 << 20,
        // UAO.
        (7, 2) => 1 << 4,
        // Nobody made it, and nothing else is there. Reserved places read as 0 too.
        (0, 0 | 6) | (2..=7, _) => 0,
        _ => return None,
    };
    let number = 0xc000 | u32::from(r.crm) << 3 | u32::from(r.op2);
    let all = SHOWN.iter().chain([&SAYS_WHICH]);
    let here = all.filter(|feature| feature.field.register == number);
    let value = here.fold(own, |value, one| value | one.level << one.field.shift);
    Some(SystemValue(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_wire::arm64::lacks;

    /// `mrs x0, REGISTER`, and there only the lowest 15 bits of its number differ.
    fn numbered(register: u32) -> SystemRegister {
        SystemRegister::from_word(0xd538_0000 | (register & 0x7fff) << 5)
    }
    /// Our own kernel wouldn't start on a CPU that lacks one of them.
    #[test]
    fn the_kernel_finds_what_a_program_is_told_of() {
        let read = |register| read_id(numbered(register)).expect("it's there").0;
        let needed = SHOWN.iter().chain([&SAYS_WHICH]);
        assert_eq!(lacks(needed, read), None);
        assert_eq!(read(0xc030), 0x21_1120, "ID_AA64ISAR0_EL1");
        assert_eq!(read(0xc020), 0x11, "all ones would say that it has no FP");
        let pa_range_bits = match read(0xc038) & 0xf {
            0b0000 => 32,
            0b0001 => 36,
            0b0010 => 40,
            0b0011 => 42,
            0b0100 => 44,
            0b0101 => 48,
            0b0110 => 52,
            other => panic!("unknown ID_AA64MMFR0_EL1.PARange encoding {other:#b}"),
        };
        assert_eq!(
            pa_range_bits, PA_BITS,
            "ID_AA64MMFR0_EL1.PARange must match PA_BITS"
        );
    }
}
