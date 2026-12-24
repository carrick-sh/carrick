//! The guest-visible ISA, independent of any optional extensions on the host.
use crate::state::{ExceptionLevel, SystemValue};
use crate::{Instruction, SimdCompute, SystemRegister};

/// An optional part of the architecture that this CPU has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    Fp,
    AdvSimd,
    Crc32,
    /// `LDADD`, `CAS` and their like (FEAT_LSE). EL1 may always use them.
    AtomicsAtEl0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestCpuProfile;

pub const GUEST_CPU_PROFILE: GuestCpuProfile = GuestCpuProfile;

impl GuestCpuProfile {
    pub const fn has(self, feature: Feature) -> bool {
        match feature {
            Feature::Fp | Feature::AdvSimd | Feature::Crc32 => true,
            Feature::AtomicsAtEl0 => false,
        }
    }

    pub(crate) fn admits(self, instruction: Instruction, el: ExceptionLevel) -> bool {
        let required = match instruction {
            Instruction::AtomicRmw(_) | Instruction::AtomicCas(_) if el == ExceptionLevel::El0 => {
                Feature::AtomicsAtEl0
            }
            Instruction::SimdCompute(SimdCompute::FloatingPoint) => Feature::Fp,
            Instruction::SimdCompute(SimdCompute::AdvancedSimd) | Instruction::SimdCopy(_) => {
                Feature::AdvSimd
            }
            Instruction::Crc32(_) => Feature::Crc32,
            _ => return true,
        };
        self.has(required)
    }

    /// Architectural ID reads are routed to this Rust-side profile, never
    /// copied from the host's. EL0 sees less than EL1.
    pub(crate) fn read_id(self, r: SystemRegister, el: ExceptionLevel) -> Option<SystemValue> {
        if (r.op0, r.op1, r.crn) != (3, 0, 0) {
            return None;
        }
        let el0 = el == ExceptionLevel::El0;
        let value = match (r.crm, r.op2) {
            (4, 0) => {
                // FEAT_FP and FEAT_AdvSIMD use 0 for baseline, 0xf for absent.
                let fp = if self.has(Feature::Fp) { 0 } else { 0xf };
                let simd = if self.has(Feature::AdvSimd) { 0 } else { 0xf };
                (simd << 20) | (fp << 16) | if el0 { 0 } else { 0x11 }
            }
            (6, 0) => {
                (u64::from(self.has(Feature::Crc32)) << 16)
                    | (u64::from(self.has(Feature::AtomicsAtEl0)) << 21)
            }
            // The debugger's registers of the first version, which every CPU has. None of them does anything here.
            (5, 0) if !el0 => 0x10_1006,
            // 40 bits of physical address, 16 bits of address-space id, and pages of 4 KiB only.
            (7, 0) if !el0 => 0x0f00_0022,
            // PAN, with `AT S1E1RP` and `AT S1E1WP`.
            (7, 1) if !el0 => 2 << 20,
            // UAO.
            (7, 2) if !el0 => 1 << 4,
            (0, 5) if el0 => 1 << 31, // MPIDR's reserved one bit, no topology exposure
            (0, 5) => return None,    // each CPU has its own
            // A synthetic MIDR and REVIDR, and no extension that isn't above. Reserved places read as 0 too.
            (0, 0 | 6) | (2..=7, _) => 0,
            _ => return None,
        };
        Some(SystemValue(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ProgramCounter;
    use crate::translate::{ExitReason, GuestInstruction, InstructionClass};

    #[test]
    fn id_registers_and_el0_agree_on_the_features() {
        let profile = GUEST_CPU_PROFILE;
        let isar0 = SystemRegister::from_word(0xd538_0603);
        let pfr0 = SystemRegister::from_word(0xd538_0404);
        assert_eq!(
            profile.read_id(isar0, ExceptionLevel::El0),
            Some(SystemValue(1 << 16))
        );
        assert_eq!(
            profile.read_id(pfr0, ExceptionLevel::El0),
            Some(SystemValue(0))
        );
        assert_eq!(
            GuestInstruction::decode_el0(ProgramCounter(0), 0xf821_0002).class(),
            InstructionClass::Exit(ExitReason::Undefined)
        );
        assert_eq!(
            GuestInstruction::decode_el0(ProgramCounter(0), 0x9ac1_4c02).class(),
            InstructionClass::Exit(ExitReason::RegisterCompute)
        );
    }
}
